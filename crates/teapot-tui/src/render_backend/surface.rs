//! The drawing surface wrapper views draw on, and `Rect`.
//!
//! A view gets a `&mut Surface` and draws text into rectangles. Everything is
//! clipped to the surface: drawing outside it, or into an empty rectangle,
//! does nothing and never panics. Text is data, never terminal control: the
//! backend replaces control characters in drawn text before they reach the
//! terminal, so a hostile header value cannot move the cursor or change the
//! title.
//!
//! While drawing, a view records the rectangles the mouse can act on
//! ([`Surface::record_hit`]). The program keeps the last frame's table and
//! fills [`super::event::Mouse::hit`] from it, so `update` learns what was
//! clicked without redoing layout. Regions recorded later win (overlays are
//! drawn last, so they are on top).
//!
//! Owner: bn-12r.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

use ftui_render::budget::DegradationLevel;
use ftui_render::frame::Frame;
use ftui_widgets::Widget as _;
use ftui_widgets::borders::{BorderSet, BorderType};

use super::style::{self, Role, Style};

// bn-3ahk: one border for every overlay.

/// The glyphs every panel border is drawn with (bn-3ahk).
///
/// One choice per terminal, made at start from its capabilities, never from
/// the frame budget. A frame the renderer simplifies keeps the same border, so Tour,
/// Help, Editor, Intercept, Palette and every dialog look alike on one
/// terminal, and a terminal without box drawing gets ASCII in all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BorderGlyphs {
    /// Square Unicode lines (`┌─┐│└┘`).
    Unicode,
    /// `+-|`, for a terminal without box drawing (the Linux console,
    /// `FTUI_GLYPH_MODE=ascii`).
    Ascii,
}

static ASCII_BORDERS: AtomicBool = AtomicBool::new(false);

impl BorderGlyphs {
    /// The choice for this terminal: ASCII when its glyph policy has no
    /// Unicode line drawing.
    #[must_use]
    pub fn detect() -> Self {
        if ftui_core::glyph_policy::GlyphPolicy::detect().unicode_line_drawing {
            Self::Unicode
        } else {
            Self::Ascii
        }
    }

    /// The glyphs panels use from now on (the program sets them once).
    pub fn set(self) {
        ASCII_BORDERS.store(self == Self::Ascii, Ordering::Relaxed);
    }

    /// The glyphs panels use now; Unicode until [`Self::set`] says otherwise.
    #[must_use]
    pub fn current() -> Self {
        if ASCII_BORDERS.load(Ordering::Relaxed) {
            Self::Ascii
        } else {
            Self::Unicode
        }
    }

    const fn set_of(self) -> BorderSet {
        match self {
            Self::Unicode => BorderSet::SQUARE,
            Self::Ascii => BorderSet::ASCII,
        }
    }
}

// bn-1upj: the escape set, moved here from `views::flows::body` so the grid
// and tree adapters (and every view) share it without an adapter depending
// on a view.

/// Whether `c` is shown escaped: C0 (but tab), DEL, C1, and the invisible
/// or reordering characters (the same set the CLI escapes).
#[must_use]
pub const fn needs_escape(c: char) -> bool {
    matches!(c as u32, 0x00..=0x08 | 0x0A..=0x1F | 0x7F..=0x9F) || is_hidden(c)
}

/// Whether `c` is an invisible or reordering character.
///
/// Format characters (bidirectional controls, zero-width characters, tags),
/// line and paragraph separators, the combining grapheme joiner and the
/// Hangul fillers. Kept in step with the CLI's list (`teapot`
/// `format/escape.rs`).
#[must_use]
pub const fn is_hidden(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

/// A rectangle of cells: `x`, `y` is the top-left corner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Rect {
    /// Left column.
    pub x: u16,
    /// Top row.
    pub y: u16,
    /// Width in columns.
    pub width: u16,
    /// Height in rows.
    pub height: u16,
}

impl Rect {
    /// A rectangle.
    #[must_use]
    pub const fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// One past the right edge.
    #[must_use]
    pub const fn right(self) -> u16 {
        self.x.saturating_add(self.width)
    }

    /// One past the bottom edge.
    #[must_use]
    pub const fn bottom(self) -> u16 {
        self.y.saturating_add(self.height)
    }

    /// Whether it has no cells.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Whether the cell `(x, y)` is inside.
    #[must_use]
    pub const fn contains(self, x: u16, y: u16) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }

    /// The part inside both.
    #[must_use]
    pub fn intersection(self, other: Self) -> Self {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        if right <= x || bottom <= y {
            return Self::new(x, y, 0, 0);
        }
        Self::new(x, y, right - x, bottom - y)
    }

    /// Shrunk by `margin` cells on every side (empty if too small).
    #[must_use]
    pub const fn inset(self, margin: u16) -> Self {
        let twice = margin.saturating_mul(2);
        Self {
            x: self.x.saturating_add(margin),
            y: self.y.saturating_add(margin),
            width: self.width.saturating_sub(twice),
            height: self.height.saturating_sub(twice),
        }
    }

    /// A `width` x `height` rectangle centred in this one (clamped to fit).
    #[must_use]
    pub fn centered(self, width: u16, height: u16) -> Self {
        let w = width.min(self.width);
        let h = height.min(self.height);
        Self::new(
            self.x + (self.width - w) / 2,
            self.y + (self.height - h) / 2,
            w,
            h,
        )
    }

    /// Row `i` of this rectangle as a one-row rectangle (empty past the end).
    #[must_use]
    pub const fn row(self, i: u16) -> Self {
        if i >= self.height {
            return Self::new(self.x, self.bottom(), self.width, 0);
        }
        Self::new(self.x, self.y + i, self.width, 1)
    }

    pub(in crate::render_backend) const fn to_ftui(self) -> ftui_core::geometry::Rect {
        ftui_core::geometry::Rect::new(self.x, self.y, self.width, self.height)
    }

    pub(in crate::render_backend) const fn from_ftui(r: ftui_core::geometry::Rect) -> Self {
        Self::new(r.x, r.y, r.width, r.height)
    }
}

/// A run of text in one style.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Span<'a> {
    /// The text. Newlines are not line breaks here; use several [`Line`]s.
    pub text: Cow<'a, str>,
    /// Its style.
    pub style: Style,
}

impl<'a> Span<'a> {
    /// Text in the default style.
    #[must_use]
    pub fn raw(text: impl Into<Cow<'a, str>>) -> Self {
        Self {
            text: text.into(),
            style: Style::new(),
        }
    }

    /// Text in a style.
    #[must_use]
    pub fn styled(text: impl Into<Cow<'a, str>>, style: Style) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }

    /// Text in a role's style.
    #[must_use]
    pub fn role(text: impl Into<Cow<'a, str>>, role: Role) -> Self {
        Self::styled(text, role.style())
    }

    /// Columns the text takes on screen ([`super::cols::display_cols`]).
    #[must_use]
    pub fn width(&self) -> usize {
        super::cols::display_cols(&self.text)
    }
}

/// One line of styled text: spans drawn left to right.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Line<'a> {
    /// The spans.
    pub spans: Vec<Span<'a>>,
}

impl<'a> Line<'a> {
    /// A line of one unstyled span.
    #[must_use]
    pub fn raw(text: impl Into<Cow<'a, str>>) -> Self {
        Self {
            spans: vec![Span::raw(text)],
        }
    }

    /// A line of one styled span.
    #[must_use]
    pub fn styled(text: impl Into<Cow<'a, str>>, style: Style) -> Self {
        Self {
            spans: vec![Span::styled(text, style)],
        }
    }

    /// A line of these spans.
    #[must_use]
    pub fn from_spans(spans: impl IntoIterator<Item = Span<'a>>) -> Self {
        Self {
            spans: spans.into_iter().collect(),
        }
    }

    /// Adds a span at the end.
    #[must_use]
    pub fn push(mut self, span: Span<'a>) -> Self {
        self.spans.push(span);
        self
    }

    /// Columns the line takes on screen.
    #[must_use]
    pub fn width(&self) -> usize {
        self.spans.iter().map(Span::width).sum()
    }

    /// Rows needed to draw this line with [`Wrap::Word`].
    #[must_use]
    pub(crate) fn word_wrap_height(&self, width: u16) -> u16 {
        let width = usize::from(width);
        if self.width() <= width {
            return 1;
        }
        u16::try_from(
            self.to_ftui()
                .wrap(width, ftui_text::WrapMode::WordChar)
                .len(),
        )
        .unwrap_or(u16::MAX)
    }

    fn to_ftui(&self) -> ftui_text::Line<'_> {
        ftui_text::Line::from_spans(
            self.spans
                .iter()
                .map(|s| ftui_text::Span::styled(s.text.as_ref(), style::to_ftui(s.style))),
        )
    }
}

impl<'a> From<&'a str> for Line<'a> {
    fn from(text: &'a str) -> Self {
        Self::raw(text)
    }
}

impl From<String> for Line<'static> {
    fn from(text: String) -> Self {
        Self::raw(text)
    }
}

/// How text longer than its rectangle is laid out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Wrap {
    /// Cut at the right edge.
    #[default]
    Clip,
    /// Wrap at word boundaries, breaking long words.
    Word,
    /// Wrap at any character (hex dumps, tokens).
    Char,
}

/// A region the mouse can act on, recorded during `view`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hit {
    /// What the region is, as `"<owner>.<thing>"` (`"flows.row"`,
    /// `"confirm.button"`). Each owner chooses its own names.
    pub target: &'static str,
    /// Which one: a row number, a button index, a tab index.
    pub index: usize,
    /// The rectangle recorded, so `update` can find the offset inside it.
    pub rect: Rect,
}

/// The regions recorded in one frame, in drawing order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HitTable {
    regions: Vec<Hit>,
}

impl HitTable {
    /// The topmost region at `(x, y)`: the last one recorded that contains it.
    #[must_use]
    pub fn at(&self, x: u16, y: u16) -> Option<Hit> {
        self.regions
            .iter()
            .rev()
            .find(|h| h.rect.contains(x, y))
            .copied()
    }

    /// Every region, in drawing order.
    #[must_use]
    pub fn regions(&self) -> &[Hit] {
        &self.regions
    }
}

/// What views draw on. See the module docs.
pub struct Surface<'f, 'p> {
    frame: &'f mut Frame<'p>,
    hits: &'f mut HitTable,
}

impl<'f, 'p> Surface<'f, 'p> {
    pub(in crate::render_backend) const fn new(
        frame: &'f mut Frame<'p>,
        hits: &'f mut HitTable,
    ) -> Self {
        Self { frame, hits }
    }

    /// The whole surface (the terminal, in a running program).
    #[must_use]
    pub const fn area(&self) -> Rect {
        Rect::new(0, 0, self.frame.buffer.width(), self.frame.buffer.height())
    }

    /// Fills `area` with blanks in `style` (a background).
    pub fn fill(&mut self, area: Rect, style: Style) {
        let area = area.intersection(self.area());
        if area.is_empty() {
            return;
        }
        let blank = " ".repeat(usize::from(area.width));
        let lines: Vec<Line<'_>> = (0..area.height)
            .map(|_| Line::styled(blank.as_str(), style))
            .collect();
        self.text(area, &lines, Wrap::Clip);
    }

    /// Draws `text` at `(x, y)` on one row, clipped at the right edge of the
    /// surface. Returns the columns used.
    pub fn print(&mut self, x: u16, y: u16, text: &str, style: Style) -> u16 {
        let full = self.area();
        let area = Rect::new(x, y, full.right().saturating_sub(x), 1).intersection(full);
        if area.is_empty() {
            return 0;
        }
        self.line(area, &Line::styled(text, style));
        u16::try_from(super::cols::display_cols(text))
            .unwrap_or(u16::MAX)
            .min(area.width)
    }

    /// Draws one line in the first row of `area`, clipped to its width.
    pub fn line(&mut self, area: Rect, line: &Line<'_>) {
        self.text(area.row(0), std::slice::from_ref(line), Wrap::Clip);
    }

    /// Draws lines top to bottom in `area`, wrapped or clipped.
    pub fn text(&mut self, area: Rect, lines: &[Line<'_>], wrap: Wrap) {
        self.text_scrolled(area, lines, wrap, 0);
    }

    /// Like [`Surface::text`], starting `skip` rows down (after wrapping).
    pub fn text_scrolled(&mut self, area: Rect, lines: &[Line<'_>], wrap: Wrap, skip: u16) {
        let area = area.intersection(self.area());
        if area.is_empty() {
            return;
        }
        let text = ftui_text::Text::from_lines(lines.iter().map(Line::to_ftui));
        let mode = match wrap {
            Wrap::Clip => ftui_text::WrapMode::None,
            Wrap::Word => ftui_text::WrapMode::WordChar,
            Wrap::Char => ftui_text::WrapMode::Char,
        };
        ftui_widgets::paragraph::Paragraph::new(text)
            .wrap(mode)
            .scroll((skip, 0))
            .render(area.to_ftui(), self.frame());
    }

    /// Draws a bordered panel with `title` in its top border and returns the
    /// area inside the border (no padding: the caller lays out the inside). Fills the inside with `style`'s background.
    pub fn panel(&mut self, area: Rect, title: &str, style: Style) -> Rect {
        self.panel_with(area, title, style, BorderGlyphs::current())
    }

    /// [`Self::panel`] with the given glyphs. The border does not follow the
    /// frame budget's `SimpleBorders` (bn-3ahk, bn-h515): only the terminal's
    /// capability picks the glyphs. Stronger budget levels keep the
    /// toolkit's own behavior.
    pub(crate) fn panel_with(
        &mut self,
        area: Rect,
        title: &str,
        style: Style,
        glyphs: BorderGlyphs,
    ) -> Rect {
        let area = area.intersection(self.area());
        if area.is_empty() {
            return area;
        }
        let block = ftui_widgets::block::Block::bordered()
            .border_type(BorderType::Custom(glyphs.set_of()))
            .padding(ftui_core::geometry::Sides::all(0))
            .title(title)
            .border_style(style::to_ftui(Role::Border.style().patch(style)))
            .style(style::to_ftui(style));
        let inner = Rect::from_ftui(block.inner(area.to_ftui()));
        let level = self.frame.degradation;
        let lift = level == DegradationLevel::SimpleBorders;
        if lift {
            self.frame.set_degradation(DegradationLevel::Full);
        }
        block.render(area.to_ftui(), self.frame);
        if lift {
            self.frame.set_degradation(level);
        }
        inner
    }

    /// Records that `rect` is the region `target` number `index` in this
    /// frame, for mouse hit testing. Clipped to the surface.
    pub fn record_hit(&mut self, rect: Rect, target: &'static str, index: usize) {
        let rect = rect.intersection(self.area());
        if !rect.is_empty() {
            self.hits.regions.push(Hit {
                target,
                index,
                rect,
            });
        }
    }

    /// Shows the text cursor at `(x, y)` after this frame (a focused input).
    pub fn set_cursor(&mut self, x: u16, y: u16) {
        if self.area().contains(x, y) {
            self.frame.set_cursor(Some((x, y)));
            self.frame.set_cursor_visible(true);
        }
    }

    /// The ftui frame, for widget adapters in `render_backend` (each in its
    /// own file). Views never see it.
    pub(in crate::render_backend) const fn frame(&mut self) -> &mut Frame<'p> {
        self.frame
    }
}

impl std::fmt::Debug for Surface<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Surface")
            .field("area", &self.area())
            .field("hits", &self.hits.regions.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-3ahk: a panel's border is the terminal's choice, the same under
    /// a simplified frame; ASCII only when the terminal has no box drawing.
    #[test]
    fn panel_borders_follow_the_terminal_not_the_frame_budget() {
        use ftui_render::grapheme_pool::GraphemePool;

        let mut pool = GraphemePool::new();
        let mut hits = HitTable::default();
        for (glyphs, corners) in [
            (BorderGlyphs::Unicode, ['┌', '┐', '│', '─']),
            (BorderGlyphs::Ascii, ['+', '+', '|', '-']),
        ] {
            for level in [DegradationLevel::Full, DegradationLevel::SimpleBorders] {
                let mut frame = Frame::new(14, 6, &mut pool);
                frame.set_degradation(level);
                let area = Rect::new(0, 0, 14, 6);
                let inner = Surface::new(&mut frame, &mut hits).panel_with(
                    area,
                    "Help",
                    Style::new(),
                    glyphs,
                );
                assert_eq!(inner, Rect::new(1, 1, 12, 4));
                for ((x, y), glyph) in [(0, 0), (13, 0), (0, 1), (1, 5)].into_iter().zip(corners) {
                    assert_eq!(
                        frame
                            .buffer
                            .get(x, y)
                            .and_then(|cell| cell.content.as_char()),
                        Some(glyph),
                        "{glyphs:?} border at ({x}, {y}) with {level:?}"
                    );
                }
                assert_eq!(frame.degradation, level, "the frame's level is restored");
            }
        }
    }

    #[test]
    fn rect_helpers_clip_and_never_underflow() {
        let r = Rect::new(2, 3, 10, 4);
        assert_eq!(r.intersection(Rect::new(0, 0, 5, 5)), Rect::new(2, 3, 3, 2));
        assert!(r.intersection(Rect::new(50, 50, 1, 1)).is_empty());
        assert!(Rect::new(0, 0, 1, 1).inset(3).is_empty());
        assert_eq!(
            Rect::new(0, 0, 80, 24).centered(20, 6),
            Rect::new(30, 9, 20, 6)
        );
        assert_eq!(Rect::new(0, 0, 4, 2).centered(20, 6), Rect::new(0, 0, 4, 2));
        assert!(r.row(4).is_empty());
        assert_eq!(r.row(1), Rect::new(2, 4, 10, 1));
    }

    #[test]
    fn the_last_region_recorded_wins() {
        let mut table = HitTable::default();
        table.regions.push(Hit {
            target: "under",
            index: 0,
            rect: Rect::new(0, 0, 10, 10),
        });
        table.regions.push(Hit {
            target: "over",
            index: 1,
            rect: Rect::new(2, 2, 2, 2),
        });
        assert_eq!(table.at(3, 3).map(|h| h.target), Some("over"));
        assert_eq!(table.at(8, 8).map(|h| h.target), Some("under"));
        assert_eq!(table.at(10, 10), None);
    }
}
