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
//! hiding: a cookie or authorization value is hidden to the end of the line.
//!
//! Keys: Up/Down or `k`/`j`, PageUp/PageDown, Home, End (follow), `w` toggles
//! warnings and errors only, Esc or `L` closes.
//!
//! Owner: bn-pcp.

use std::borrow::Cow;

use crate::app::{App, Msg, actions};
use crate::render_backend::modal::fill_overlay;
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Level, Line, LogBuffer, LogLine, Modal, MouseKind, Rect, Role,
    Span, Style, Surface,
};

/// What replaces a masked value.
pub const REDACTED: &str = "[redacted]";

/// Names whose value is hidden to the end of the line (the value may hold
/// spaces: `Bearer x`, `a=1; b=2`).
const LINE_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// Names whose value (one word, or one quoted string) is hidden.
const WORD_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "x-auth-token",
    "session",
    "sessionid",
    "credential",
    "credentials",
];

const fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// The end of a one-word value that starts at `start` in `text`: the next
/// whitespace, or the closing quote of a quoted value.
fn word_end(text: &str, start: usize) -> usize {
    let rest = &text[start..];
    if let Some(quote) = rest.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let mut escaped = false;
        for (i, c) in rest.char_indices().skip(1) {
            match c {
                '\\' if !escaped => {
                    escaped = true;
                    continue;
                }
                c if c == quote && !escaped => return start + i + c.len_utf8(),
                _ => {}
            }
            escaped = false;
        }
        return text.len();
    }
    rest.find(char::is_whitespace)
        .map_or(text.len(), |i| start + i)
}

/// `text` with credential values replaced by [`REDACTED`].
///
/// Recognizes `name: value` and `name=value` (any case, names in
/// [`LINE_KEYS`] and [`WORD_KEYS`], also as the end of a longer name such as
/// `x-session-token` or `access_token`), and a `Bearer`/`Basic` word followed
/// by a token anywhere.
#[must_use]
pub fn mask(text: &str) -> Cow<'_, str> {
    let lower = text.to_ascii_lowercase();
    // (start, end) byte ranges to replace; found left to right.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let Some(c) = text[at..].chars().next() else {
            break;
        };
        let width = c.len_utf8();
        let boundary = at == 0 || !text[..at].chars().next_back().is_some_and(is_word_char);
        if !is_word_char(c) || !boundary {
            at += width;
            continue;
        }
        // A whole name: letters, digits, `_` and `-`.
        let name_end = text[at..]
            .find(|ch: char| !is_word_char(ch))
            .map_or(text.len(), |i| at + i);
        let name = &lower[at..name_end];
        let after = &text[name_end..];
        let sep = after.trim_start_matches(' ');
        let value_start = name_end + (after.len() - sep.len());
        let masked_end = if sep.starts_with(':') || sep.starts_with('=') {
            let value_start = value_start + 1;
            let value_start = value_start
                + (text[value_start..].len() - text[value_start..].trim_start_matches(' ').len());
            if LINE_KEYS.iter().any(|k| name.ends_with(k)) {
                Some((value_start, text.len()))
            } else if WORD_KEYS.iter().any(|k| name.ends_with(k)) {
                Some((value_start, word_end(text, value_start)))
            } else {
                None
            }
        } else if (name == "bearer" || name == "basic") && !sep.is_empty() && name_end < text.len()
        {
            let start = value_start;
            Some((start, word_end(text, start)))
        } else {
            None
        };
        match masked_end {
            Some((start, end)) if end > start => {
                spans.push((start, end));
                at = end;
            }
            _ => at = name_end.max(at + width),
        }
    }
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (start, end) in spans {
        out.push_str(&text[from..start]);
        out.push_str(REDACTED);
        from = end;
    }
    out.push_str(&text[from..]);
    Cow::Owned(out)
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
}
