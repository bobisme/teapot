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
            Self::Error => Role::Error,
        }
    }

    const fn lifetime(self) -> Duration {
        match self {
            Self::Info | Self::Success => INFO_FOR,
            Self::Error => ERROR_FOR,
        }
    }
}

/// One toast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    /// What it is about.
    pub level: Level,
    /// The escaped text.
    pub text: String,
    /// Time left.
    pub remaining: Duration,
}

/// The toasts on screen, oldest first.
#[derive(Debug, Clone, Default)]
pub struct Toasts {
    items: Vec<Toast>,
}

/// `text` with control characters shown as `\u{..}` escapes and cut to
/// [`MAX_CHARS`] characters.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n >= MAX_CHARS {
            out.push('…');
            break;
        }
        if c.is_control() {
            out.push_str(&c.escape_unicode().to_string());
        } else {
            out.push(c);
        }
    }
    out
}

impl Toasts {
    /// Shows `text`. The same text again restarts the toast instead of
    /// stacking a copy.
    pub fn push(&mut self, level: Level, text: &str) {
        let text = escape(text);
        if let Some(same) = self
            .items
            .iter_mut()
            .find(|t| t.level == level && t.text == text)
        {
            same.remaining = level.lifetime();
            return;
        }
        if self.items.len() >= MAX {
            self.items.remove(0);
        }
        self.items.push(Toast {
            level,
            text,
            remaining: level.lifetime(),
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
    fn control_characters_are_escaped_and_long_text_is_cut() {
        assert_eq!(escape("a\x1b[31mb\r\n"), "a\\u{1b}[31mb\\u{d}\\u{a}");
        let long = "x".repeat(MAX_CHARS * 2);
        assert_eq!(escape(&long).chars().count(), MAX_CHARS + 1);
    }
}
