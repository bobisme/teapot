//! Toasts: short messages that fade by themselves. Refusals appear here
//! carrying the command that fixes them, and the stop key's report.
//!
//! The queue is driven by [`Toasts::tick`], which the model's tick calls with
//! the time since the last tick. Text is escaped when it is pushed, so a
//! message that quotes captured data cannot carry a control character to the
//! terminal (plan 7.2).
//!
//! Owner: bn-2kd.

use std::time::Duration;

use crate::render_backend::Role;
use crate::render_backend::cols::{display_cols, wrap as wrap_cols};
use crate::render_backend::surface::needs_escape;
use crate::render_backend::text_area::graphemes;

/// The most toasts kept; the oldest goes first.
pub const MAX: usize = 4;

/// How long an informational toast stays.
pub const INFO_FOR: Duration = Duration::from_secs(4);

/// How long a refusal or error stays: long enough to read and copy a command.
pub const ERROR_FOR: Duration = Duration::from_secs(10);

/// The longest toast text kept, in characters.
pub const MAX_CHARS: usize = 240;

/// What a toast is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Something happened (a stop, a replay).
    Info,
    /// Something worked.
    Success,
    /// Something needs attention but nothing failed (bn-zir9: a host kept
    /// intercepted with a command to pass it through).
    Warning,
    /// A refusal or failure.
    Error,
}

impl Level {
    /// The look of the toast.
    #[must_use]
    pub const fn role(self) -> Role {
        match self {
            Self::Info => Role::Accent,
            Self::Success => Role::Success,
            Self::Warning => Role::Warning,
            Self::Error => Role::Error,
        }
    }

    const fn lifetime(self) -> Duration {
        match self {
            Self::Info | Self::Success => INFO_FOR,
            // Long enough to read and copy the command it carries.
            Self::Warning | Self::Error => ERROR_FOR,
        }
    }
}

/// One toast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    /// What it is about.
    pub level: Level,
    /// The escaped text: the whole reason, which is never cut to fit.
    pub text: String,
    /// A file path the text is about, escaped. It is drawn last, and it is
    /// the one part that is shortened (in the middle) when the toast does
    /// not fit (bn-2m82).
    pub path: Option<String>,
    /// Time left.
    pub remaining: Duration,
    pause_notice: bool,
}

/// The toasts on screen, oldest first.
#[derive(Debug, Clone, Default)]
pub struct Toasts {
    items: Vec<Toast>,
}

/// `text` with the shared escape set shown as `\u{..}` escapes.
///
/// Control characters and the invisible and reordering ones
/// ([`needs_escape`]) are named. The text is cut to [`MAX_CHARS`] characters,
/// a cap on what is held, not a width: measure the result with
/// [`display_cols`].
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n >= MAX_CHARS {
            out.push('…');
            break;
        }
        if c.is_control() || needs_escape(c) {
            out.push_str(&c.escape_unicode().to_string());
        } else {
            out.push(c);
        }
    }
    out
}

/// A path shown inline only when at least this many columns are left.
const MIN_INLINE_PATH: usize = 16;

/// `text` broken at spaces into lines of at most `width` columns (a run of
/// spaces is one); a word wider than a line is broken inside, between
/// grapheme clusters.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let words: Vec<&str> = text.split(' ').filter(|w| !w.is_empty()).collect();
    wrap_cols(&words.join(" "), width)
}

/// `path` in at most `width` columns: when it is wider, the middle is
/// replaced by `…` and the file name stays. A grapheme cluster (a letter and
/// its marks, an emoji) is never parted.
#[must_use]
pub fn shorten_middle(path: &str, width: usize) -> String {
    if display_cols(path) <= width {
        return path.to_owned();
    }
    if width <= 1 {
        return "…".repeat(width);
    }
    let start = path.rfind('/').unwrap_or(0);
    let mut tail = &path[start..];
    // The whole name does not fit with an ellipsis: keep its end.
    let budget = width - 1;
    let mut keep = String::new();
    if display_cols(tail) > budget {
        let mut used = 0;
        let mut from = tail.len();
        let clusters: Vec<&str> = graphemes(tail).collect();
        for g in clusters.iter().rev() {
            let cw = display_cols(g);
            if used + cw > budget {
                break;
            }
            used += cw;
            from -= g.len();
        }
        tail = &tail[from..];
        // A mark at the cut would be left without its base.
        while let Some(g) = graphemes(tail).next()
            && display_cols(g) == 0
        {
            tail = &tail[g.len()..];
        }
        return format!("…{tail}");
    }
    let room = budget - display_cols(tail);
    let mut used = 0;
    for g in graphemes(&path[..start]) {
        let cw = display_cols(g);
        if used + cw > room {
            break;
        }
        used += cw;
        keep.push_str(g);
    }
    format!("{keep}…{tail}")
}

/// The lines a toast takes in `inner` columns.
///
/// `text` is word-wrapped, whole, then `path` comes after it. The path goes to the end of the last line when it
/// fits, else to a line of its own (a second line), else is shortened in the
/// middle ([`shorten_middle`]); the text is never cut (bn-2m82).
#[must_use]
pub fn layout(text: &str, path: Option<&str>, inner: usize) -> Vec<String> {
    let inner = inner.max(1);
    let mut lines = wrap(text, inner);
    let Some(path) = path.filter(|p| !p.is_empty()) else {
        return lines;
    };
    let last = lines.last().map_or(0, |l| display_cols(l));
    let room = inner.saturating_sub(last + 1);
    let inline = if display_cols(path) <= room {
        Some(path.to_owned())
    } else if lines.len() > 1 && room >= MIN_INLINE_PATH {
        Some(shorten_middle(path, room))
    } else {
        None
    };
    match (inline, lines.last_mut()) {
        (Some(p), Some(l)) if !l.is_empty() => {
            l.push(' ');
            l.push_str(&p);
        }
        _ => lines.push(shorten_middle(path, inner)),
    }
    lines
}

impl Toasts {
    /// Shows `text`. The same text again restarts the toast instead of
    /// stacking a copy.
    pub fn push(&mut self, level: Level, text: &str) {
        self.push_with_path(level, text, None);
    }

    /// Shows `text` and, after it, `path`: the reason comes first, and when
    /// the toast does not fit the path alone is shortened.
    pub fn push_with_path(&mut self, level: Level, text: &str, path: Option<&str>) {
        self.push_entry(level, text, path, false);
    }

    pub(crate) fn pause_notices(&mut self, clear: bool, messages: &[String]) {
        if clear {
            self.items.retain(|toast| !toast.pause_notice);
        }
        for text in messages {
            self.push_entry(Level::Info, text, None, true);
        }
    }

    fn push_entry(&mut self, level: Level, text: &str, path: Option<&str>, pause_notice: bool) {
        let text = escape(text);
        let path = path.filter(|p| !p.is_empty()).map(escape);
        if let Some(same) = self.items.iter_mut().find(|t| {
            t.level == level && t.text == text && t.path == path && t.pause_notice == pause_notice
        }) {
            same.remaining = level.lifetime();
            return;
        }
        if self.items.len() >= MAX {
            self.items.remove(0);
        }
        self.items.push(Toast {
            level,
            text,
            path,
            remaining: level.lifetime(),
            pause_notice,
        });
    }

    /// Ages every toast by `dt` and drops the ones that ran out.
    pub fn tick(&mut self, dt: Duration) {
        for toast in &mut self.items {
            toast.remaining = toast.remaining.saturating_sub(dt);
        }
        self.items.retain(|t| !t.remaining.is_zero());
    }

    /// The toasts, oldest first.
    #[must_use]
    pub fn items(&self) -> &[Toast] {
        &self.items
    }

    /// Whether none is showing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Removes every toast.
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_toast_expires_after_its_lifetime_and_errors_last_longer() {
        let mut toasts = Toasts::default();
        toasts.push(Level::Info, "a");
        toasts.push(Level::Error, "b");
        toasts.tick(INFO_FOR);
        assert_eq!(toasts.items().len(), 1);
        assert_eq!(toasts.items()[0].text, "b");
        toasts.tick(ERROR_FOR);
        assert!(toasts.is_empty());
    }

    #[test]
    fn the_same_text_restarts_and_the_queue_is_bounded() {
        let mut toasts = Toasts::default();
        toasts.push(Level::Info, "same");
        toasts.tick(Duration::from_secs(3));
        toasts.push(Level::Info, "same");
        assert_eq!(toasts.items().len(), 1);
        assert_eq!(toasts.items()[0].remaining, INFO_FOR);
        for n in 0..10 {
            toasts.push(Level::Info, &format!("t{n}"));
        }
        assert_eq!(toasts.items().len(), MAX);
        assert_eq!(toasts.items()[MAX - 1].text, "t9");
    }

    #[test]
    fn a_short_toast_is_one_line_and_a_long_one_wraps_whole() {
        assert_eq!(layout("a b", None, 20), ["a b"]);
        assert_eq!(layout("a b", Some("/x/y.lua"), 20), ["a b /x/y.lua"]);
        let text = "script orders was disabled: line 5: attempt to index a nil value";
        let lines = layout(text, None, 30);
        assert!(lines.iter().all(|l| display_cols(l) <= 30), "{lines:?}");
        assert_eq!(lines.join(" "), text);
    }

    #[test]
    fn the_path_goes_last_and_is_cut_in_the_middle_keeping_the_file_name() {
        // skip-guard: test data: a path given to the code under test, never looked up here
        let path = "/home/u/.local/share/teapot/projects/long-name/scripts/orders.lua";
        let lines = layout("script orders was disabled: boom", Some(path), 40);
        assert_eq!(lines[0], "script orders was disabled: boom");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(display_cols(&lines[1]) <= 40, "{lines:?}");
        assert!(lines[1].starts_with("/home/"), "{lines:?}"); // skip-guard: test data: a path given to the code under test, never looked up here
        assert!(lines[1].contains('…') && lines[1].ends_with("/orders.lua"));
        // Room for it all: the whole path, no ellipsis.
        let all = layout("boom", Some(path), 100);
        assert_eq!(all, [format!("boom {path}")]);
    }

    #[test]
    fn widths_are_display_columns_wide_and_combining_characters() {
        // Each of these is two columns wide.
        let wide = "界".repeat(10);
        let lines = layout(&wide, None, 8);
        assert!(lines.iter().all(|l| display_cols(l) <= 8), "{lines:?}");
        assert_eq!(lines.concat(), wide);
        // `e` + combining acute: one column, two chars.
        let path = "/dir/é́é́é́é́é́é́é́é́/fi\u{301}le.lua";
        let short = shorten_middle(path, 14);
        assert!(display_cols(&short) <= 14, "{short}");
        assert!(short.ends_with("le.lua") && short.contains('…'), "{short}");
        assert!(!short.starts_with('\u{301}') && !short.contains("…\u{301}"));
        // Far too narrow for anything: still within the width.
        for w in 0..6 {
            assert!(display_cols(&shorten_middle(path, w)) <= w, "{w}");
        }
    }

    #[test]
    fn control_characters_are_escaped_and_long_text_is_cut() {
        assert_eq!(escape("a\x1b[31mb\r\n"), "a\\u{1b}[31mb\\u{d}\\u{a}");
        let long = "x".repeat(MAX_CHARS * 2);
        assert_eq!(escape(&long).chars().count(), MAX_CHARS + 1);
    }

    /// bn-y6tby: the shared escape set: a hidden or reordering character is
    /// named like a control one, and the result is measured in columns.
    #[test]
    fn hidden_characters_are_named_and_clusters_are_not_split() {
        assert_eq!(escape("a\u{202e}b\u{200b}c"), "a\\u{202e}b\\u{200b}c");
        // A cut at the end of a path never parts a flag or an emoji.
        let path = "/dir/🇯🇵🇺🇸👍🏽.lua";
        for width in 0..16 {
            let short = shorten_middle(path, width);
            assert!(display_cols(&short) <= width, "{width}: {short}");
            for g in graphemes(&short) {
                assert!(
                    path.contains(g) || g == "…",
                    "{width}: {g:?} of {short:?} is not a cluster of the path"
                );
            }
        }
        // Wide words wrap by columns, cut between clusters.
        let lines = wrap("日本語日本語日本語 日本語", 8);
        assert!(lines.iter().all(|l| display_cols(l) <= 8), "{lines:?}");
        assert_eq!(lines.concat().replace(' ', ""), "日本語日本語日本語日本語");
    }
}
