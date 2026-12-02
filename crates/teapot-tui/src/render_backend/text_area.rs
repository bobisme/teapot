//! A multi-line text editing model: the toolkit's rope editor with undo and
//! redo, behind teapot's types.
//!
//! [`TextArea`] keeps the text, the cursor and the selection and applies
//! editing keys and paste (`Ctrl+Z` undo, `Ctrl+Y` redo, `Ctrl+A` select
//! all, `Ctrl+K` delete to the end of the line, Shift with the arrows
//! selects, `Ctrl` with Left/Right moves by word). It does not draw: the
//! owner draws the lines itself ([`TextArea::line`], [`TextArea::cursor`],
//! [`TextArea::selection`]) so that every line passes through its own
//! escaper and highlighter first. Text loaded with [`TextArea::new`] or
//! [`TextArea::set_text`] is kept byte for byte (a `\r`, a control
//! character); typed and pasted text has control characters other than
//! newline and tab dropped by the editor.
//!
//! Positions are `(line, byte offset in the line)` ([`Pos`]). The owner
//! turns a click into one and calls [`TextArea::set_cursor`].
//!
//! Owner: bn-14o.

use ftui_widgets::textarea::TextArea as Inner;

use super::event::{self, Event, KeyCode, Mods};

/// A place in the text: a line and a byte offset into that line's text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pos {
    /// The line, from 0.
    pub line: usize,
    /// The byte offset into [`TextArea::line`] of that line.
    pub byte: usize,
}

/// A text being edited. See the module docs.
#[derive(Debug, Clone)]
pub struct TextArea {
    inner: Inner,
}

impl Default for TextArea {
    fn default() -> Self {
        Self::new("")
    }
}

/// The graphemes of `text` in order: what a click or a cursor step counts
/// (bn-dok4: an owner that draws the lines itself maps a column to one).
pub fn graphemes(text: &str) -> impl Iterator<Item = &str> {
    ftui_text::graphemes(text)
}

/// The byte offset of grapheme `grapheme` in `line` (the end when past it).
fn byte_of(line: &str, grapheme: usize) -> usize {
    ftui_text::graphemes(line)
        .take(grapheme)
        .map(str::len)
        .sum::<usize>()
        .min(line.len())
}

impl TextArea {
    /// A text area holding `text`, the cursor at its start.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self {
            inner: Inner::new().with_text(text).with_focus(true),
        }
    }

    /// The whole text, exactly.
    #[must_use]
    pub fn text(&self) -> String {
        self.inner.text()
    }

    /// Replaces the whole text; the cursor goes to the start and the undo
    /// history is cleared.
    pub fn set_text(&mut self, text: &str) {
        self.inner.set_text(text);
        self.inner.move_to_document_start();
    }

    /// The number of lines (an empty text has one).
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.inner.line_count().max(1)
    }

    /// Line `index` without its line end, or `None` past the last.
    #[must_use]
    pub fn line(&self, index: usize) -> Option<String> {
        self.inner.editor().line_text(index)
    }

    /// The cursor.
    #[must_use]
    pub fn cursor(&self) -> Pos {
        let c = self.inner.cursor();
        let text = self.line(c.line).unwrap_or_default();
        Pos {
            line: c.line,
            byte: byte_of(&text, c.grapheme),
        }
    }

    /// The selection, start before end; `None` when nothing is selected.
    #[must_use]
    pub fn selection(&self) -> Option<(Pos, Pos)> {
        let s = self.inner.selection()?;
        let pos = |c: ftui_text::CursorPosition| {
            let text = self.line(c.line).unwrap_or_default();
            Pos {
                line: c.line,
                byte: byte_of(&text, c.grapheme),
            }
        };
        let (a, b) = (pos(s.anchor), pos(s.head));
        (a != b).then(|| if a <= b { (a, b) } else { (b, a) })
    }

    /// Puts the cursor at `pos` (kept within the text; a byte inside a
    /// grapheme goes to the grapheme's start) and clears the selection: a
    /// click (bn-dok4).
    pub fn set_cursor(&mut self, pos: Pos) {
        let line = pos.line.min(self.line_count() - 1);
        let text = self.line(line).unwrap_or_default();
        let mut grapheme = 0;
        let mut at = 0;
        for g in ftui_text::graphemes(&text) {
            if at + g.len() > pos.byte {
                break;
            }
            at += g.len();
            grapheme += 1;
        }
        self.inner
            .set_cursor_position(ftui_text::CursorPosition::new(line, grapheme, 0));
    }

    /// Whether there is an edit to undo.
    #[must_use]
    pub fn can_undo(&self) -> bool {
        self.inner.editor().can_undo()
    }

    /// Undoes the last edit.
    pub fn undo(&mut self) {
        self.inner.undo();
    }

    /// Redoes the last undone edit.
    pub fn redo(&mut self) {
        self.inner.redo();
    }

    /// Gives a key or paste event to the editor. `page` is the number of
    /// lines `PageUp` and `PageDown` move (the owner's visible height). Escape,
    /// Tab and Back-Tab are left to the owner. True when the text, the
    /// cursor or the selection changed.
    pub fn handle(&mut self, event: &Event, page: usize) -> bool {
        match event {
            Event::Key(k) if matches!(k.code, KeyCode::Esc | KeyCode::Tab | KeyCode::BackTab) => {
                false
            }
            Event::Key(k) if matches!(k.code, KeyCode::PageUp | KeyCode::PageDown) => {
                let shift = k.mods.contains(Mods::SHIFT);
                for _ in 0..page.max(1) {
                    match (k.code, shift) {
                        (KeyCode::PageUp, false) => self.inner.move_up(),
                        (KeyCode::PageUp, true) => self.inner.select_up(),
                        (_, false) => self.inner.move_down(),
                        (_, true) => self.inner.select_down(),
                    }
                }
                true
            }
            Event::Key(_) | Event::Paste(_) => {
                event::to_ftui(event).is_some_and(|raw| self.inner.handle_event(&raw))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render_backend::Key;

    fn typed(area: &mut TextArea, text: &str) {
        for c in text.chars() {
            area.handle(&Event::Key(Key::char(c)), 1);
        }
    }

    #[test]
    fn loaded_text_is_kept_exactly_and_typing_edits_at_the_cursor() {
        let mut area = TextArea::new("GET / HTTP/1.1\r\nHost: a\n\n{\"qty\":1}");
        assert_eq!(area.line_count(), 4);
        assert_eq!(area.line(0).as_deref(), Some("GET / HTTP/1.1"));
        assert_eq!(area.cursor(), Pos { line: 0, byte: 0 });
        for _ in 0..3 {
            area.handle(&Event::Key(Key::new(KeyCode::Down)), 1);
        }
        area.handle(&Event::Key(Key::new(KeyCode::End)), 1);
        area.handle(&Event::Key(Key::new(KeyCode::Left)), 1);
        area.handle(&Event::Key(Key::new(KeyCode::Backspace)), 1);
        typed(&mut area, "-1");
        assert_eq!(area.text(), "GET / HTTP/1.1\r\nHost: a\n\n{\"qty\":-1}");
        assert!(area.can_undo());
        area.undo();
        area.undo();
        area.undo();
        assert_eq!(area.text(), "GET / HTTP/1.1\r\nHost: a\n\n{\"qty\":1}");
    }

    #[test]
    fn the_cursor_is_a_byte_offset_and_selection_is_ordered() {
        let mut area = TextArea::new("héllo");
        area.handle(&Event::Key(Key::new(KeyCode::End)), 1);
        assert_eq!(area.cursor().byte, "héllo".len());
        area.handle(
            &Event::Key(Key {
                code: KeyCode::Left,
                mods: Mods::SHIFT,
            }),
            1,
        );
        let (a, b) = area.selection().expect("a selection");
        assert_eq!((a.byte, b.byte), ("héll".len(), "héllo".len()));
        assert!(!area.handle(&Event::Key(Key::new(KeyCode::Esc)), 1));
    }

    #[test]
    fn set_cursor_takes_a_byte_and_keeps_within_the_text() {
        let mut area = TextArea::new("héllo\nab");
        area.set_cursor(Pos { line: 0, byte: 3 });
        assert_eq!(area.cursor(), Pos { line: 0, byte: 3 });
        // Inside `é` (bytes 1..3): its start.
        area.set_cursor(Pos { line: 0, byte: 2 });
        assert_eq!(area.cursor(), Pos { line: 0, byte: 1 });
        area.set_cursor(Pos { line: 9, byte: 99 });
        assert_eq!(area.cursor(), Pos { line: 1, byte: 2 });
        typed(&mut area, "c");
        assert_eq!(area.text(), "héllo\nabc");
    }

    #[test]
    fn page_keys_move_by_the_given_page() {
        let mut area = TextArea::new("a\nb\nc\nd\ne");
        area.handle(&Event::Key(Key::new(KeyCode::PageDown)), 3);
        assert_eq!(area.cursor().line, 3);
        area.handle(&Event::Key(Key::new(KeyCode::PageUp)), 2);
        assert_eq!(area.cursor().line, 1);
    }
}
