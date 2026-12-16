//! A one-line text input with entry history, for the filter bar (bn-13v) and
//! the command line (bn-fh0).
//!
//! [`TextInput`] wraps the toolkit's input widget (editing keys, paste, word
//! moves, horizontal scrolling, entry recall with Up/Down) behind teapot's
//! types. The owner decides what Enter, Tab and Escape mean: they are not
//! given to the widget, and [`TextInput::push_history`] records an entry when
//! the owner submits it. The completion popover is not here; it is drawn by
//! `overlays::completion` with plain [`Surface`] calls.
//!
//! Positions in the value are bytes (what the filter parser's spans use);
//! [`TextInput::column_of`] turns one into a screen column, so an error can
//! be marked under its token even when the text is scrolled.
//!
//! Owner: bn-13v.

use ftui_widgets::Widget as _;
use ftui_widgets::input::TextInput as Inner;

use super::event::{self, Event, Key, KeyCode};
use super::style::{self, Role};
use super::surface::{Rect, Surface};

/// A focused one-line input. See the module docs.
#[derive(Debug, Clone)]
pub struct TextInput {
    inner: Inner,
}

impl TextInput {
    /// An empty input that keeps the last `history` submitted entries and
    /// takes at most `max_len` characters.
    #[must_use]
    pub fn new(history: usize, max_len: usize) -> Self {
        let inner = Inner::new()
            .with_history(history)
            .with_max_length(max_len)
            .with_focused(true)
            .with_style(style::to_ftui(Role::Text.style()))
            .with_placeholder_style(style::to_ftui(Role::Muted.style()));
        Self { inner }
    }

    /// The same input showing `text` (muted) while it is empty.
    #[must_use]
    pub fn with_placeholder(mut self, text: &str) -> Self {
        self.inner = self.inner.with_placeholder(text);
        self
    }

    /// The text.
    #[must_use]
    pub fn value(&self) -> &str {
        self.inner.value()
    }

    /// Replaces the text; the cursor goes to the end.
    pub fn set_value(&mut self, text: &str) {
        self.inner.set_value(text);
        self.inner
            .handle_event(&ftui_core::event::Event::Key(event::key_to_ftui(Key::new(
                KeyCode::End,
            ))));
    }

    /// The cursor, as a byte offset into [`Self::value`].
    #[must_use]
    pub fn cursor_byte(&self) -> usize {
        let value = self.inner.value();
        ftui_text::graphemes(value)
            .take(self.inner.cursor())
            .map(str::len)
            .sum::<usize>()
            .min(value.len())
    }

    /// Gives a key or paste event to the input. Enter, Tab, Back-Tab and
    /// Escape are left to the owner. True when the text changed (a recalled
    /// history entry counts).
    pub fn handle(&mut self, event: &Event) -> bool {
        match event {
            Event::Key(k)
                if matches!(
                    k.code,
                    KeyCode::Enter | KeyCode::Tab | KeyCode::BackTab | KeyCode::Esc
                ) =>
            {
                return false;
            }
            Event::Key(_) | Event::Paste(_) => {}
            _ => return false,
        }
        let Some(raw) = event::to_ftui(event) else {
            return false;
        };
        let before = self.inner.value().to_owned();
        self.inner.handle_event(&raw);
        self.inner.value() != before
    }

    /// Records the text as the newest history entry (empty text and a repeat
    /// of the newest entry are skipped).
    pub fn push_history(&mut self) {
        self.inner.push_history();
    }

    /// The history, oldest first.
    #[must_use]
    pub fn history(&self) -> Vec<String> {
        self.inner.history().map(str::to_owned).collect()
    }

    /// The screen column where byte `at` of the value is drawn when the input
    /// is drawn in `area`, or `None` when that part is scrolled out of view.
    #[must_use]
    pub fn column_of(&self, area: Rect, at: usize) -> Option<u16> {
        let value = self.inner.value();
        let at = floor_boundary(value, at);
        let cursor = self.cursor_byte();
        let (cursor_x, _) = self.inner.cursor_position(area.to_ftui());
        // How far the text is scrolled, from where the widget puts the cursor.
        let cursor_cells = super::cols::display_cols(&value[..cursor]);
        let scroll = cursor_cells.saturating_sub(usize::from(cursor_x.saturating_sub(area.x)));
        let cells = super::cols::display_cols(&value[..at]);
        let rel = cells.checked_sub(scroll)?;
        let rel = u16::try_from(rel).ok()?;
        (rel < area.width).then(|| area.x + rel)
    }

    /// Display width of `text` in cells (for lining marks up under it).
    #[must_use]
    pub fn width_of(text: &str) -> usize {
        super::cols::display_cols(text)
    }

    /// Draws the input in `area` (one row is used), with the terminal cursor
    /// at the edit position. Call [`Self::column_of`] after this, in the same
    /// frame: drawing settles the horizontal scroll.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let area = area.intersection(surface.area());
        if area.is_empty() {
            return;
        }
        let row = Rect::new(area.x, area.y, area.width, 1);
        self.inner.render(row.to_ftui(), surface.frame());
        let (x, y) = self.inner.cursor_position(row.to_ftui());
        surface.set_cursor(x, y);
    }
}

fn floor_boundary(s: &str, at: usize) -> usize {
    let mut at = at.min(s.len());
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(input: &mut TextInput, text: &str) {
        for c in text.chars() {
            input.handle(&Event::Key(Key::char(c)));
        }
    }

    #[test]
    fn typing_edits_and_the_cursor_is_a_byte_offset() {
        let mut input = TextInput::new(8, 100);
        typed(&mut input, "héllo");
        assert_eq!(input.value(), "héllo");
        assert_eq!(input.cursor_byte(), "héllo".len());
        assert!(!input.handle(&Event::Key(Key::new(KeyCode::Left))));
        assert_eq!(input.cursor_byte(), "héll".len());
        assert!(input.handle(&Event::Key(Key::new(KeyCode::Backspace))));
        assert_eq!(input.value(), "hélo");
        assert!(!input.handle(&Event::Key(Key::new(KeyCode::Enter))));
        assert!(input.handle(&Event::Paste("x".into())));
        assert_eq!(input.value(), "hélxo");
    }

    #[test]
    fn history_recalls_older_entries() {
        let mut input = TextInput::new(8, 100);
        typed(&mut input, "status:5xx");
        input.push_history();
        input.set_value("");
        typed(&mut input, "host:a");
        input.push_history();
        input.set_value("");
        assert!(input.handle(&Event::Key(Key::new(KeyCode::Up))));
        assert_eq!(input.value(), "host:a");
        assert!(input.handle(&Event::Key(Key::new(KeyCode::Up))));
        assert_eq!(input.value(), "status:5xx");
        assert_eq!(input.history(), ["status:5xx", "host:a"]);
    }

    #[test]
    fn columns_follow_the_text() {
        let mut input = TextInput::new(8, 100);
        input.set_value("ab stauts:5xx");
        let area = Rect::new(10, 0, 40, 1);
        assert_eq!(input.column_of(area, 3), Some(13));
        assert_eq!(input.column_of(area, 0), Some(10));
        // A narrow area scrolls to the cursor at the end: the start is gone.
        let narrow = Rect::new(0, 0, 5, 1);
        assert_eq!(input.column_of(narrow, 0), None);
        assert!(input.column_of(narrow, 12).is_some());
    }
}
