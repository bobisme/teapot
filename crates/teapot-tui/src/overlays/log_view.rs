//! The in-app log view, masked as the log file is.
//!
//! Engine and TUI logs go to the rotating file and to the [`LogBuffer`]; this
//! overlay (`L`, or `log.open` from the palette) shows the buffer, newest at
//! the bottom, following new lines until you scroll up. Plan 10.3: nothing
//! else writes to the terminal.
//!
//! The engine masks at the source (`teapot_engine::obs::mask`: header values
//! and tokens are never logged) and the buffer escapes control characters.
//! This view is the last line of defence: before a line is drawn,
//! [`mask`] replaces the value of anything that names a credential
//! (`authorization`, `cookie`, `set-cookie`, `token`, `password`, ...) and
//! any `Bearer`/`Basic` token with `[redacted]`. It errs on the side of
//! hiding: a cookie or authorization value is hidden to the end of the line,
//! and so is a sensitive name written as a header line (`X-Api-Key: v`).
//! teapot's own point selectors (`--at cookie:session`) are read as the
//! message recorder reads them, by its one rule (bn-3ih89).
//!
//! Keys: Up/Down or `k`/`j`, PageUp/PageDown, Home, End (follow), `w` toggles
//! warnings and errors only, Esc or `L` closes.
//!
//! Owner: bn-pcp.

use std::borrow::Cow;

use teapot_core::redact::scan::{self, End};
use teapot_core::redact::{HeaderKind, Redactor, message};

use crate::app::{App, Msg, actions};
use crate::render_backend::modal::fill_overlay;
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Level, Line, LogBuffer, LogLine, Modal, MouseKind, Rect, Role,
    Span, Style, Surface,
};

/// What replaces a masked value.
pub const REDACTED: &str = "[redacted]";

/// `text` with credential values replaced by [`REDACTED`].
///
/// bn-3ih89: teapot's own point selectors (`--at cookie:session`,
/// `p1:cookie:sid`) are read by the message recorder's one rule
/// ([`message::hold_selectors`]): a selector stays readable, one where a
/// value stands is hidden with that value, and the rest of the line is
/// masked by [`mask_values`].
#[must_use]
pub fn mask(text: &str) -> Cow<'_, str> {
    message::hold_selectors(text, |marked| mask_values(marked).into_owned())
        .map_or_else(|| mask_values(text), Cow::Owned)
}

/// `text` with credential values replaced by [`REDACTED`], no selector read.
///
/// Policy only (bn-13yf round 14): keys and values are read by teapot-core's
/// one tokenizer ([`scan`]: a name bare or quoted, decoded; a quoted key
/// that hides its name is sensitive), and how a value is read by its one
/// header-kind decision ([`Redactor::header_kind`], bn-13yf round 16). A
/// field name (`Authorization`, `Cookie`, `Set-Cookie`, their lookalikes and
/// suffix forms) hides the rest of the line (the value may hold spaces:
/// `Digest a=1, b=2`, `a=1; b=2`); any other sensitive name hides its
/// value. A `Bearer`/`Basic` word followed by a
/// token hides the token anywhere, and so does the secret of a
/// `user:secret@host` token, with a scheme before it or not (bn-3jfd).
fn mask_values(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let redactor = Redactor::standard();
    // (range, extent) of each value to replace ([`scan::union`]).
    let mut spans: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)> = Vec::new();
    let reader = scan::Reader::new(bytes);
    // th-yscks1: what is kept per value is charged to the reader.
    let span_bytes = 2 * std::mem::size_of::<(std::ops::Range<usize>, std::ops::Range<usize>)>()
        + scan::UNION_PER_SPAN;
    // th-29jt70: every span kept is held first; past the budget, the rest
    // of the line from that span on is hidden (fail closed).
    let mut keep = |range: std::ops::Range<usize>, extent: std::ops::Range<usize>| {
        if reader.hold(span_bytes) {
            spans.push((range, extent));
            true
        } else {
            let rest = range.start.min(extent.start)..text.len();
            spans.push((rest.clone(), rest));
            false
        }
    };
    for key in reader.keys() {
        let kind = key
            .name
            .as_deref()
            .map_or(HeaderKind::Word, |n| redactor.header_kind(n.as_bytes()));
        // bn-3ih89: a field, a sensitive name written as a header line
        // (`X-Api-Key: a b`) and a key that hides its name, by the
        // recorder's one decision, are hidden to the end of the line.
        if kind.is_field() || message::header_line_kind(&redactor, key.name.as_deref()).is_some() {
            // Policy: a field is hidden to the end of the line.
            let start = reader.value_start(&key);
            if start < text.len() && !keep(start..text.len(), start..text.len()) {
                break;
            }
        } else if kind != HeaderKind::NotSensitive
            && let Some(value) = reader.value(&key, End::Word)
            && !keep(value.range, value.extent)
        {
            break;
        }
    }
    for (s, e) in scheme_tokens(text) {
        if !keep(s..e, s..e) {
            break;
        }
    }
    // th-27rme1: the union of the values; no value hides another. bn-3jfd,
    // th-29jt70: the secret of every `user:secret@host` token, read by the
    // same reader as a stream and merged in one pass (one rule with the
    // export's and the recorder's).
    let mut out = String::new();
    let mut from = 0;
    scan::merged(
        &scan::union(&spans),
        reader.userinfo_secrets(),
        |region, _, _| {
            if from == 0 && out.is_empty() {
                out.reserve(text.len());
            }
            out.push_str(&text[from..region.start]);
            out.push_str(REDACTED);
            from = region.end;
        },
    );
    if out.is_empty() && from == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[from..]);
    Cow::Owned(out)
}

/// The token after each `Bearer` or `Basic` word (any case): the next word,
/// up to white space.
fn scheme_tokens(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut words = text
        .split_whitespace()
        .map(|w| (w.as_ptr() as usize - text.as_ptr() as usize, w));
    while let Some((_, word)) = words.next() {
        let scheme = word.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        if (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic"))
            && let Some((at, token)) = words.next()
        {
            out.push((at, at + token.len()));
        }
    }
    out
}

/// The log view overlay.
#[derive(Debug)]
pub struct LogView {
    buffer: LogBuffer,
    /// Rows above the newest line; 0 follows the log.
    up: usize,
    /// Show warnings and errors only.
    problems_only: bool,
    /// The rows the last frame had room for.
    height: std::cell::Cell<usize>,
}

impl LogView {
    /// A view of `buffer` (shared: new lines appear while it is open).
    #[must_use]
    pub const fn new(buffer: LogBuffer) -> Self {
        Self {
            buffer,
            up: 0,
            problems_only: false,
            height: std::cell::Cell::new(0),
        }
    }

    fn shown(&self) -> Vec<LogLine> {
        let mut lines = self.buffer.lines();
        if self.problems_only {
            lines.retain(|l| l.level <= Level::Warn);
        }
        lines
    }

    const fn scroll(&mut self, older: bool, by: usize) {
        self.up = if older {
            self.up.saturating_add(by)
        } else {
            self.up.saturating_sub(by)
        };
    }

    /// One line as drawn: level, target, masked text.
    #[must_use]
    pub fn render_line(line: &LogLine) -> String {
        format!(
            "{:<5} {} {}",
            line.level.as_str(),
            line.target,
            mask(&line.text)
        )
    }
}

const fn role(level: Level) -> Role {
    match level {
        Level::Error => Role::Error,
        Level::Warn => Role::Warning,
        Level::Info => Role::Text,
        Level::Debug | Level::Trace => Role::Muted,
    }
}

impl Modal<Msg> for LogView {
    fn name(&self) -> &'static str {
        actions::LOG
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let page = self.height.get().max(2) - 1;
        match event {
            Event::Key(key) => match (key.code, key.typed()) {
                (KeyCode::Esc, _) | (_, Some('L' | 'q')) => Handled::Close,
                (KeyCode::Up, _) | (_, Some('k')) => {
                    self.scroll(true, 1);
                    Handled::Consumed
                }
                (KeyCode::Down, _) | (_, Some('j')) => {
                    self.scroll(false, 1);
                    Handled::Consumed
                }
                (KeyCode::PageUp, _) => {
                    self.scroll(true, page);
                    Handled::Consumed
                }
                (KeyCode::PageDown, _) => {
                    self.scroll(false, page);
                    Handled::Consumed
                }
                (KeyCode::Home, _) => {
                    self.up = usize::MAX;
                    Handled::Consumed
                }
                (KeyCode::End, _) => {
                    self.up = 0;
                    Handled::Consumed
                }
                (_, Some('w')) => {
                    self.problems_only = !self.problems_only;
                    self.up = 0;
                    Handled::Consumed
                }
                _ => Handled::Consumed,
            },
            Event::Mouse(m) => {
                match m.kind {
                    MouseKind::ScrollUp => self.scroll(true, 3),
                    MouseKind::ScrollDown => self.scroll(false, 3),
                    _ => {}
                }
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let area = screen.inset(1);
        fill_overlay(surface, area, Style::new());
        let title = if self.problems_only {
            "Log (warnings and errors)"
        } else {
            "Log"
        };
        let inner = surface.panel(area, title, Style::new());
        let body = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        let rows = usize::from(body.height);
        self.height.set(rows);
        let lines = self.shown();
        let end = lines
            .len()
            .saturating_sub(self.up.min(lines.len().saturating_sub(1)));
        let start = end.saturating_sub(rows);
        let texts: Vec<String> = lines[start..end].iter().map(Self::render_line).collect();
        let drawn: Vec<Line<'_>> = lines[start..end]
            .iter()
            .zip(&texts)
            .map(|(l, t)| Line::from_spans([Span::role(t.as_str(), role(l.level))]))
            .collect();
        surface.text(body, &drawn, crate::render_backend::Wrap::Clip);
        let status = format!(
            "{} lines{}   Up/Down scroll  End follows  w warnings only  Esc closes",
            lines.len(),
            match self.buffer.dropped() {
                0 => String::new(),
                n => format!(" ({n} older dropped)"),
            }
        );
        surface.line(
            Rect::new(body.x, body.bottom(), body.width, 1),
            &Line::from_spans([Span::role(status, Role::Muted)]),
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("j/k".to_owned(), "scroll"),
            ("w".to_owned(), "problems"),
            ("Esc".to_owned(), "close"),
        ]
    }
}

/// Opens the log view (`L`).
pub fn open(app: &mut App) -> Cmd<Msg> {
    let view = LogView::new(app.log().clone());
    app.open(view);
    Cmd::None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_masked() {
        for (input, hidden) in [
            ("sent Authorization: Bearer abc123 ok", "abc123"),
            ("cookie=sid=abc123; theme=dark", "abc123"),
            ("set-cookie: sid=abc123", "abc123"),
            ("req token=abc123 done", "abc123"),
            (r#"password="abc 123" done"#, "abc 123"),
            ("header Bearer abc123", "abc123"),
            ("x-session-token: abc123", "abc123"),
        ] {
            let out = mask(input);
            assert!(!out.contains(hidden), "{input} -> {out}");
            assert!(out.contains(REDACTED), "{input} -> {out}");
        }
        assert_eq!(mask("connection=7 closed"), "connection=7 closed");
        assert_eq!(mask("token=a done"), "token=[redacted] done");
    }

    /// bn-1mmnk: an error reaches the log recorded (`message_for_record`),
    /// and the log view masks it again: every value of the selector table
    /// stays withheld there too.
    #[test]
    fn the_values_of_the_selector_table_are_masked_in_the_log() {
        use teapot_core::redact::message::SELECTOR_CASES;
        for case in SELECTOR_CASES {
            let recorded = teapot_core::redact::message_for_record(case.text);
            let shown = mask(&recorded);
            for value in case.values {
                assert!(!shown.contains(value), "{:?} -> {shown:?}", case.text);
            }
        }
    }

    /// bn-3ih89: the log view reads a line's selectors by the recorder's
    /// one rule. Every row of the selector table, the bypasses of review
    /// cr-2pd8ut among them, read as the line came (not recorded first):
    /// a text of selectors only is shown as it is, no value of a row is
    /// shown, and each selector the recorder writes back is shown too.
    #[test]
    fn the_selector_table_reads_the_same_in_the_log() {
        use teapot_core::redact::message::{SELECTOR_CASES, selectors};
        let mut wrong = Vec::new();
        for case in SELECTOR_CASES {
            let shown = mask(case.text);
            let recorded = teapot_core::redact::message_for_record(case.text);
            let leaked = case.values.iter().any(|v| shown.contains(v));
            let widened = case.values.is_empty() && shown != case.text;
            // A selector the recorder withholds is never shown; one it
            // shows is, but where the log hides a field to the end of the
            // line (its policy: `{"Cookie": "a=1"} --at cookie:a`).
            let lost = selectors(case.text)
                .into_iter()
                .map(|s| &case.text[s])
                .any(|s| match (recorded.contains(s), shown.contains(s)) {
                    (false, true) => true,
                    (true, false) => !shown.ends_with(REDACTED),
                    _ => false,
                });
            if leaked || widened || lost {
                wrong.push(format!(
                    "{:?}\n  log: {shown:?}\n  rec: {recorded:?}",
                    case.text
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// bn-3jw9m: `(where it is built, the message now, the message before)`,
    /// `{n}` the name (`a_message_built_on_a_typed_name_stays_readable`).
    const TYPED_NAME_ROWS: &[(&str, &str, &str)] = &[
        (
            "authz_compare identity advice",
            "own-data needs a declared identity for {n} (until then such a page keeps its class); declare it with `teapot sessions set {n} --identity NAME,EMAIL,ID`",
            "own-data needs a declared identity for {n}: `teapot sessions set {n} --identity NAME,EMAIL,ID` (until then such a page keeps its class)",
        ),
        (
            "authz_compare identity advice with the login macro's fields",
            "own-data needs a declared identity for {n} (until then such a page keeps its class); the login macro sends the user-name fields `username`, `email`, so declare them with `teapot sessions set {n} --identity <value>,<value>`",
            "own-data needs a declared identity for {n}: the login macro sends the user-name fields `username`, `email`: declare them with `teapot sessions set {n} --identity <value>,<value>` (until then such a page keeps its class)",
        ),
        (
            "crawl/browser/auth.rs",
            "every request goes through the session sender as {n}, with its cookies by cookie matching (3 for the seeds)",
            "every request goes through the session sender as {n}: its cookies by cookie matching (3 for the seeds)",
        ),
        (
            "fuzz.rs macro note",
            "step 2 of macro {n} is fuzzed; the 1 step(s) before it run once and bind the values step 2 needs",
            "macro {n}: step 2 is fuzzed; the 1 step(s) before it run once and bind the values step 2 needs",
        ),
        (
            "lua/commands.rs script failure",
            "{n} failed: attempt to call a nil value",
            "{n}: attempt to call a nil value",
        ),
        (
            "lua/commands.rs stopped command",
            "{n} was stopped: the engine is shutting down",
            "{n}: the engine is shutting down",
        ),
        (
            "lua/commands.rs removed command",
            "no command named {n} (a script reload removed it)",
            "no command named {n}: a script reload removed it",
        ),
        (
            "lua/ops/cmd.rs standard input",
            "{n} cannot read standard input in a script; text = \"-\" reads it, so put the text itself in text",
            "{n}: text = \"-\" reads standard input, which a script does not have; put the text itself in text",
        ),
        (
            "lua/payload.rs payload source",
            "the payload source cmd:{n} failed: the command ended (script-error)",
            "cmd:{n}: the command ended (script-error)",
        ),
        (
            "scan.rs macro steps",
            "steps 1 to 2 of macro {n} run first (3 request(s)); at most 9 with the allowance for expired values",
            "macro {n}: steps 1 to 2 run first (3 request(s)); at most 9 with the allowance for expired values",
        ),
        (
            "scan/fresh.rs earlier step failed",
            "macro {n} failed before step 2: the login was refused (login-refused); the scan stopped and nothing was retried",
            "macro {n}: before step 2: the login was refused (login-refused); the scan stopped and nothing was retried",
        ),
        (
            "macros/run.rs foreign secret",
            "macro m names the secrets of session {n}, and it runs as bob; a macro may use only the secrets of the session it runs as, and nothing was sent",
            "macro m names the secrets of session {n}, and it runs as {n}: a macro may use only the secrets of the session it runs as; nothing was sent",
        ),
        (
            "macros/run.rs needs a session",
            "macro m uses a reference, which needs a named session, and it runs as {n}; pass --session with a session's name, and nothing was sent",
            "macro m uses a reference, which needs a named session, and it runs as {n}: pass --session with a session's name; nothing was sent",
        ),
        (
            "commands/macros.rs session list",
            "; the macro names the secrets of sessions a, {n}; select the session it was made for",
            "; the macro names the secrets of sessions a, {n}: select the session it was made for",
        ),
        (
            "macros/record.rs cookie rule",
            "session.cookie.{n} is set by step 1 (Set-Cookie) into the session's jar, and sent by step 2",
            "session.cookie.{n}: set by step 1 (Set-Cookie) into the session's jar, sent by step 2",
        ),
        (
            "teapot-store sessions error",
            "the stored jar of session {n} is not valid (not JSON)",
            "session {n}: the stored jar is not valid (not JSON)",
        ),
        (
            "script_commands.rs bad argument type",
            "argument a of script command {n} has unknown type \"x\"",
            "script command {n}: argument a has unknown type \"x\"",
        ),
        (
            "TUI sessions check line",
            "sessions check {n} · logged-in · probe https://h.test/me as {n} 200, as anon 401 · 2 units",
            "sessions check {n}: logged-in · probe https://h.test/me: as {n} 200, as anon 401 · 2 units",
        ),
        (
            "TUI sessions check done",
            "sessions check {n} · done",
            "sessions check {n}: done",
        ),
        (
            "TUI macro line",
            "macro {n} · completed · 3 of 3 steps done (3 units, as bob)",
            "macro {n}: completed: 3 of 3 steps done (3 units, as bob)",
        ),
        (
            "TUI login wait",
            "stopped waiting for a login as {n}; no session was stored",
            "stopped waiting for a login as {n}: no session was stored",
        ),
        (
            "lead title (params discover)",
            "Discovered query parameter {n} on GET /items",
            "Discovered query parameter {n}: GET /items",
        ),
        (
            "lead title (api diff)",
            "Undocumented query parameter {n} on GET /items",
            "Undocumented query parameter {n}: GET /items",
        ),
    ];

    /// bn-3jw9m: a message built on a name the user chose (a session, a
    /// macro, a script command, a parameter) puts no colon after it, so the
    /// recorder and the log view read its reason as prose even when the name
    /// looks sensitive (`token`, `session`). Each row is `(where it is built,
    /// the message now, the message before)`, `{n}` the name. A message that
    /// was read as `name: value` (the old text) loses its reason in the
    /// recorder or the log view, or in both.
    #[test]
    fn a_message_built_on_a_typed_name_stays_readable() {
        let mut wrong = Vec::new();
        for name in ["token", "session"] {
            for (place, now, before) in TYPED_NAME_ROWS {
                let (now, before) = (now.replace("{n}", name), before.replace("{n}", name));
                // A lead title is stored through the core's name rule and read
                // back through it (`leads list`), not through the recorder.
                let title = place.starts_with("lead title");
                let readable = |text: &str| {
                    teapot_core::redact::message_for_record(text) == text
                        && mask(text) == text
                        && (!title || Redactor::standard().text(text) == text)
                };
                if !readable(&now) {
                    wrong.push(format!(
                        "{place} ({name}): the new text is masked\n  rec: {:?}\n  log: {:?}",
                        teapot_core::redact::message_for_record(&now),
                        mask(&now)
                    ));
                }
                if readable(&before) {
                    wrong.push(format!(
                        "{place} ({name}): the old text was not masked, so the row proves nothing: {before:?}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// bn-13yf round 12: every name of the one list, bare and in quotes,
    /// with `=` and `:` and any spacing, has its value hidden
    /// (TESTMARKER-13yf-log-view-matrix).
    #[test]
    fn every_sensitive_name_in_every_form_is_masked() {
        use teapot_core::redact::{sensitive_exact_names, sensitive_name_parts};
        // bn-13yf round 13: bare, quoted, and quoted values whose end a
        // scanner can get wrong (the secret where a wrong end leaks it).
        let value_forms = |v: &str| -> Vec<String> {
            let mut out = vec![v.to_owned(), format!("\"{v}\"")];
            for n in 1..=6 {
                let run = "\\".repeat(n);
                out.push(if n % 2 == 1 {
                    format!("\"pre{run}\"{v}\"")
                } else {
                    format!("\"{v}{run}\"")
                });
            }
            out.push(format!("'pre\\'{v}'"));
            out.push(format!("\"pre\\\"{v}"));
            out.push(format!("\"{v}"));
            out
        };
        let mut leaked = Vec::new();
        for name in sensitive_exact_names().iter().chain(sensitive_name_parts()) {
            for sep in ['=', ':'] {
                for (before, after) in [("", ""), ("", " "), ("", "\t"), (" ", ""), (" ", " ")] {
                    for key_quote in ["", "\"", "'"] {
                        for value in value_forms("OPAQUE13YF") {
                            let line = format!(
                                "got {key_quote}{name}{key_quote}{before}{sep}{after}{value} ok"
                            );
                            if mask(&line).contains("OPAQUE13YF") {
                                leaked.push(line);
                            }
                        }
                    }
                }
            }
        }
        assert!(leaked.is_empty(), "{} leak: {leaked:#?}", leaked.len());
    }

    /// bn-13yf round 14: every spelling of every sensitive name as a JSON
    /// key (`\uXXXX` anywhere, all escaped, `\/`, surrogate pairs, keys that
    /// hide their name; plain and shown inside a string) hides its value, a
    /// lookalike too; a different non-ASCII name keeps it
    /// (TESTMARKER-13yf-log-view-key-encodings).
    #[test]
    fn every_key_spelling_is_read_decoded() {
        use teapot_core::redact::{scan, sensitive_exact_names, sensitive_name_parts};
        const OPAQUE: &str = "OPAQUE13YF";
        let redactor = Redactor::standard();
        let (mut leaked, mut widened, mut cases) = (Vec::new(), Vec::new(), 0);
        let spellings = sensitive_exact_names()
            .iter()
            .chain(sensitive_name_parts())
            .flat_map(|name| scan::spellings(name))
            .chain(scan::kept_spellings());
        {
            for spelling in spellings {
                // Hidden: a sensitive name, a lookalike of one, one that
                // hides itself, or a line key (the rest of the line).
                let hidden = spelling.imitates
                    || spelling
                        .decoded
                        .as_deref()
                        .is_none_or(|n| redactor.is_sensitive_name(n.as_bytes()));
                for sep in [':', '='] {
                    let written = &spelling.written;
                    let escaped = spelling.escaped();
                    for line in [
                        format!("got {{\"{written}\"{sep} \"{OPAQUE}\"}} ok"),
                        format!("got {{\"{written}\"{sep}{OPAQUE}}} ok"),
                        format!("got \"{{\\\"{escaped}\\\"{sep}\\\"{OPAQUE}\\\"}}\" ok"),
                    ] {
                        cases += 1;
                        match (hidden, mask(&line).contains(OPAQUE)) {
                            (true, true) => leaked.push(line),
                            (false, false) => widened.push(line),
                            _ => {}
                        }
                    }
                }
            }
        }
        assert!(
            leaked.is_empty() && widened.is_empty(),
            "{} of {cases} leak, {} widen:\n{leaked:#?}\n{widened:#?}",
            leaked.len(),
            widened.len()
        );
    }

    /// bn-13yf round 15: every sensitive name wrapped as bare text wraps a
    /// key (`` `n` ``, `**n**`, `[n]`, `«n»`, mixed: [`scan::wrapped`]), with
    /// `=` and `:`, spacing and value forms, hides its value; a wrapped word
    /// of [`scan::KEPT_WORDS`] keeps its value
    /// (TESTMARKER-13yf-log-view-wrapped-keys).
    /// bn-13yf round 16: the log view reads a field by the one header-kind
    /// decision: every field name (`Authorization`, `Proxy-Authorization`,
    /// `Cookie`, `Set-Cookie`, a suffix form) in every spelling, lookalikes
    /// and wrappers too, hides every token of a multi-word or multi-cookie
    /// value (TESTMARKER-13yf-log-view-header-kinds).
    #[test]
    fn every_field_is_masked_by_its_kind() {
        use teapot_core::redact::scan;
        let cases = scan::field_cases();
        assert!(cases.len() > 5_000, "{}", cases.len());
        let leaked: Vec<String> = cases
            .iter()
            .filter_map(|case| {
                let shown = mask(&case.text);
                case.secrets
                    .iter()
                    .any(|s| shown.contains(s))
                    .then(|| format!("{} -> {shown}", case.text))
            })
            .collect();
        assert!(
            leaked.is_empty(),
            "{} of {} leak:\n{}",
            leaked.len(),
            cases.len(),
            leaked[..leaked.len().min(10)].join("\n")
        );
    }

    /// bn-oex6: a sensitive key's container value (`["s"]`, `{"a":"s"}`,
    /// nested, quotes and brackets inside strings, cut or unbalanced) is
    /// hidden whole; a non-sensitive key's is kept; masking twice changes
    /// nothing (TESTMARKER-oex6-log-view-containers).
    #[test]
    fn every_container_value_is_masked_whole() {
        use teapot_core::redact::scan;
        let cases: Vec<scan::ContainerCase> = scan::container_cases()
            .into_iter()
            .chain(scan::wrapper_count_cases())
            .chain(scan::backslash_cases())
            .chain(scan::unproven_cases())
            .chain(scan::fragment_cases())
            .collect();
        assert!(cases.len() > 4_000, "{}", cases.len());
        let (mut leaked, mut widened, mut unstable) = (Vec::new(), Vec::new(), Vec::new());
        for case in &cases {
            let shown = mask(&case.text);
            match (case.withheld, shown.contains(scan::CONTAINER_SECRET)) {
                (true, true) => leaked.push(format!("{:?} -> {shown:?}", case.text)),
                (false, false) => widened.push(format!("{:?} -> {shown:?}", case.text)),
                _ => {}
            }
            if mask(&shown) != shown {
                unstable.push(format!("{:?} -> {shown:?}", case.text));
            }
        }
        assert!(
            leaked.is_empty() && widened.is_empty() && unstable.is_empty(),
            "{} of {} leak, {} widen, {} not idempotent:\n{:#?}\n{:#?}\n{:#?}",
            leaked.len(),
            cases.len(),
            widened.len(),
            unstable.len(),
            &leaked[..leaked.len().min(5)],
            &widened[..widened.len().min(5)],
            &unstable[..unstable.len().min(5)]
        );
    }

    /// th-1p6cny: a value of parts glued with no delimiter between them
    /// is masked whole: no canary survives, the kept text after an
    /// allowlisted delimiter does where every part closes, and a second
    /// pass changes nothing. Generated cases (`PROPTEST_CASES`, else 5,000).
    #[test]
    fn every_part_of_a_value_is_masked() {
        use teapot_core::redact::scan;
        let wanted = scan::parts_cases_wanted(5_000);
        let (mut leaked, mut widened, mut unstable) = (Vec::new(), Vec::new(), Vec::new());
        for seed in 0..wanted {
            let case = scan::seeded_parts_case(seed);
            let shown = mask(&case.text);
            if shown.contains(scan::PART_SECRET) {
                leaked.push(format!("{:?} -> {shown:?}", case.text));
            }
            if case.provable && !shown.contains(scan::PART_KEPT) {
                widened.push(format!("{:?} -> {shown:?}", case.text));
            }
            if mask(&shown) != shown {
                unstable.push(format!("{:?} -> {shown:?}", case.text));
            }
        }
        assert!(
            leaked.is_empty() && widened.is_empty() && unstable.is_empty(),
            "{} of {wanted} leak, {} widen, {} not idempotent:\n{:#?}\n{:#?}\n{:#?}",
            leaked.len(),
            widened.len(),
            unstable.len(),
            &leaked[..leaked.len().min(5)],
            &widened[..widened.len().min(5)],
            &unstable[..unstable.len().min(5)]
        );
    }

    /// The thread's case (th-361w2g): a lookalike `Authorization` (a
    /// Cyrillic `о`) with a multi-word Digest value hides the whole value.
    #[test]
    fn a_lookalike_authorization_hides_its_whole_value() {
        let line = "auth Authorizati\u{43e}n: Digest realm=R16R, nonce=R16N, response=R16X";
        let shown = mask(line);
        for token in ["R16R", "R16N", "R16X"] {
            assert!(!shown.contains(token), "{shown}");
        }
        assert!(shown.starts_with("auth Authorizati\u{43e}n: "), "{shown}");
    }

    #[test]
    fn every_wrapped_key_is_masked() {
        use teapot_core::redact::{scan, sensitive_exact_names, sensitive_name_parts};
        const OPAQUE: &str = "OPAQUE13YF";
        let values = [
            OPAQUE.to_owned(),
            format!("\"{OPAQUE}\""),
            format!("\"pre\\\"{OPAQUE}\""),
            format!("`{OPAQUE}`"),
            format!("**{OPAQUE}**"),
            format!("Digest {OPAQUE}"),
        ];
        let (mut leaked, mut widened, mut cases) = (Vec::new(), Vec::new(), 0);
        let names = sensitive_exact_names()
            .iter()
            .chain(sensitive_name_parts())
            .chain(&["Authorization"]);
        for name in names {
            let digest_too = name.to_ascii_lowercase().ends_with("authorization");
            for key in scan::wrapped(name) {
                for sep in ['=', ':'] {
                    for (before, after) in [("", ""), ("", " "), (" ", " ")] {
                        for value in values
                            .iter()
                            .filter(|v| digest_too || !v.starts_with("Digest"))
                        {
                            let line = format!("got {key}{before}{sep}{after}{value} ok");
                            cases += 1;
                            if mask(&line).contains(OPAQUE) {
                                leaked.push(line);
                            }
                        }
                    }
                }
            }
        }
        for word in scan::KEPT_WORDS {
            for key in scan::wrapped(word) {
                let line = format!("got {key}: {OPAQUE} ok");
                cases += 1;
                if !mask(&line).contains(OPAQUE) {
                    widened.push(line);
                }
            }
        }
        assert!(
            leaked.is_empty() && widened.is_empty(),
            "{} of {cases} leak, {} widen:\n{leaked:#?}\n{widened:#?}",
            leaked.len(),
            widened.len()
        );
    }

    #[test]
    fn masking_never_panics_on_odd_text() {
        for s in [
            "",
            ":",
            "=",
            "cookie:",
            "token=",
            "Bearer",
            "é=é token=\"é",
            "a\u{0}b: c",
        ] {
            let _ = mask(s);
        }
    }

    /// th-29jt70: the log view over the hostile user-information shapes
    /// takes steps linear in the line (`scan::steps`: the scan's bytes and
    /// the merge's spans, counted apart from any budget), at 1k, 10k, 100k.
    #[test]
    fn masking_hostile_user_information_is_linear() {
        for n in [1_000, 10_000, 100_000] {
            for (what, text) in scan::userinfo_hostile_shapes(n) {
                let len = text.len() as u64;
                let before = scan::steps();
                let _ = mask(&text);
                let counted = scan::steps() - before;
                assert!(
                    counted <= 8 * len + 8,
                    "{what} at {n}: {counted} steps for {len} bytes"
                );
            }
        }
    }

    /// bn-3jfd: the log view hides the secret of every `user:secret@host`
    /// token (no scheme, `git` or proxy style, quoted, bracketed, after a
    /// URL's scheme), keeps kept texts, and a second pass changes nothing
    /// (the matrix: `scan::userinfo_cases`).
    #[test]
    fn every_userinfo_secret_is_masked() {
        let failures = scan::userinfo_failures(true, |t| mask(t).into_owned());
        assert!(failures.is_empty(), "{}", failures.report());
    }
}
