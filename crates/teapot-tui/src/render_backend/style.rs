//! teapot's own `Style` and the colour roles views use.
//!
//! Views say what a piece of text *is* ([`Role`]) and get its style from
//! [`Role::style`], so the palette lives in one place. A view that needs a
//! one-off look builds a [`Style`] directly. Nothing here names an ftui type
//! in its public API; the conversion to ftui's style is private to
//! `render_backend`.
//!
//! Colours are 24-bit; the terminal backend maps them down for terminals with
//! fewer colours.
//!
//! Owner: bn-12r.

/// A 24-bit colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Color {
    /// Red.
    pub r: u8,
    /// Green.
    pub g: u8,
    /// Blue.
    pub b: u8,
}

impl Color {
    /// A colour from its red, green and blue parts.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Black.
    pub const BLACK: Self = Self::rgb(0, 0, 0);
    /// White.
    pub const WHITE: Self = Self::rgb(255, 255, 255);
    /// Grey for secondary text.
    pub const GREY: Self = Self::rgb(138, 138, 138);
    /// Dark grey for borders and backgrounds.
    pub const DARK_GREY: Self = Self::rgb(68, 68, 68);
    /// Red.
    pub const RED: Self = Self::rgb(224, 82, 82);
    /// Green.
    pub const GREEN: Self = Self::rgb(98, 186, 98);
    /// Yellow.
    pub const YELLOW: Self = Self::rgb(222, 184, 65);
    /// Blue.
    pub const BLUE: Self = Self::rgb(86, 156, 214);
    /// Cyan.
    pub const CYAN: Self = Self::rgb(78, 190, 196);
    /// Magenta.
    pub const MAGENTA: Self = Self::rgb(198, 120, 221);
}

/// Text attributes (bold, reverse and so on), as a set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Attrs(u8);

impl Attrs {
    /// No attributes.
    pub const NONE: Self = Self(0);
    /// Bold.
    pub const BOLD: Self = Self(1);
    /// Dim.
    pub const DIM: Self = Self(1 << 1);
    /// Italic.
    pub const ITALIC: Self = Self(1 << 2);
    /// Underlined.
    pub const UNDERLINE: Self = Self(1 << 3);
    /// Reverse video (foreground and background swapped).
    pub const REVERSE: Self = Self(1 << 4);
    /// Struck through.
    pub const STRIKETHROUGH: Self = Self(1 << 5);

    /// Both sets together.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every attribute of `other` is in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// How a piece of text looks: colours and attributes.
///
/// A `None` colour means "whatever is underneath" (the terminal's default, or
/// what an enclosing area was filled with).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Style {
    /// Foreground (text) colour.
    pub fg: Option<Color>,
    /// Background colour.
    pub bg: Option<Color>,
    /// Attributes.
    pub attrs: Attrs,
}

impl Style {
    /// The empty style: inherit everything.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fg: None,
            bg: None,
            attrs: Attrs::NONE,
        }
    }

    /// With this foreground colour.
    #[must_use]
    pub const fn fg(mut self, color: Color) -> Self {
        self.fg = Some(color);
        self
    }

    /// With this background colour.
    #[must_use]
    pub const fn bg(mut self, color: Color) -> Self {
        self.bg = Some(color);
        self
    }

    /// With these attributes added.
    #[must_use]
    pub const fn attrs(mut self, attrs: Attrs) -> Self {
        self.attrs = self.attrs.union(attrs);
        self
    }

    /// Bold.
    #[must_use]
    pub const fn bold(self) -> Self {
        self.attrs(Attrs::BOLD)
    }

    /// Dim.
    #[must_use]
    pub const fn dim(self) -> Self {
        self.attrs(Attrs::DIM)
    }

    /// Italic.
    #[must_use]
    pub const fn italic(self) -> Self {
        self.attrs(Attrs::ITALIC)
    }

    /// Underlined.
    #[must_use]
    pub const fn underline(self) -> Self {
        self.attrs(Attrs::UNDERLINE)
    }

    /// Reverse video.
    #[must_use]
    pub const fn reverse(self) -> Self {
        self.attrs(Attrs::REVERSE)
    }

    /// `other` laid over `self`: `other`'s colours win where set, attributes
    /// are added.
    #[must_use]
    pub const fn patch(self, other: Self) -> Self {
        Self {
            fg: match other.fg {
                Some(c) => Some(c),
                None => self.fg,
            },
            bg: match other.bg {
                Some(c) => Some(c),
                None => self.bg,
            },
            attrs: self.attrs.union(other.attrs),
        }
    }
}

/// What a piece of text is. Views pick a role; [`Role::style`] picks the look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Ordinary text.
    Text,
    /// Secondary text: counts, hints, placeholders.
    Muted,
    /// Something to notice: the active tab, a key in a hint.
    Accent,
    /// The selected row or the focused button.
    Selected,
    /// Column headers and titles.
    Header,
    /// Borders and separators.
    Border,
    /// A warning: the pass line near its end, an unhealthy counter.
    Warning,
    /// An error or a refusal.
    Error,
    /// Something that worked.
    Success,
    /// A leak: another user's identity in an answer (an authz cell with the
    /// reason `other-identity`). Its own colour, apart from `same`'s error.
    Leak,
}

impl Role {
    /// The style of this role.
    #[must_use]
    pub const fn style(self) -> Style {
        match self {
            Self::Text => Style::new(),
            Self::Muted => Style::new().fg(Color::GREY),
            Self::Accent => Style::new().fg(Color::CYAN).bold(),
            Self::Selected => Style::new().reverse(),
            Self::Header => Style::new().bold(),
            Self::Border => Style::new().fg(Color::DARK_GREY),
            Self::Warning => Style::new().fg(Color::YELLOW).bold(),
            Self::Error => Style::new().fg(Color::RED).bold(),
            Self::Success => Style::new().fg(Color::GREEN),
            Self::Leak => Style::new().fg(Color::MAGENTA).bold(),
        }
    }
}

/// teapot's style as ftui's.
pub(in crate::render_backend) fn to_ftui(style: Style) -> ftui_style::Style {
    let mut out = ftui_style::Style::new();
    if let Some(c) = style.fg {
        out = out.fg(ftui_render::cell::PackedRgba::rgb(c.r, c.g, c.b));
    }
    if let Some(c) = style.bg {
        out = out.bg(ftui_render::cell::PackedRgba::rgb(c.r, c.g, c.b));
    }
    let mut flags = ftui_style::StyleFlags::NONE;
    for (ours, theirs) in STYLE_FLAGS {
        if style.attrs.contains(ours) {
            flags = flags.union(theirs);
        }
    }
    if !flags.is_empty() {
        out = out.attrs(flags);
    }
    out
}

const STYLE_FLAGS: [(Attrs, ftui_style::StyleFlags); 6] = [
    (Attrs::BOLD, ftui_style::StyleFlags::BOLD),
    (Attrs::DIM, ftui_style::StyleFlags::DIM),
    (Attrs::ITALIC, ftui_style::StyleFlags::ITALIC),
    (Attrs::UNDERLINE, ftui_style::StyleFlags::UNDERLINE),
    (Attrs::REVERSE, ftui_style::StyleFlags::REVERSE),
    (Attrs::STRIKETHROUGH, ftui_style::StyleFlags::STRIKETHROUGH),
];

fn from_style_flags(flags: ftui_style::StyleFlags) -> Attrs {
    let mut attrs = Attrs::NONE;
    for (ours, theirs) in STYLE_FLAGS {
        if flags.contains(theirs) {
            attrs = attrs.union(ours);
        }
    }
    attrs
}

const fn from_color(c: ftui_render::cell::PackedRgba) -> Color {
    Color::rgb(c.r(), c.g(), c.b())
}

/// Converts an ftui text style back into the app's style.
pub(in crate::render_backend) fn from_ftui(style: ftui_style::Style) -> Style {
    Style {
        fg: style.fg.map(from_color),
        bg: style.bg.map(from_color),
        attrs: style.attrs.map_or(Attrs::NONE, from_style_flags),
    }
}

/// The style of a drawn cell, read back for tests ([`super::simulator::Screen`]).
pub(in crate::render_backend) fn from_cell(cell: &ftui_render::cell::Cell) -> Style {
    Style {
        fg: (cell.fg.a() != 0).then(|| from_color(cell.fg)),
        bg: (cell.bg.a() != 0).then(|| from_color(cell.bg)),
        attrs: from_style_flags(cell.attrs.flags().into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_overrides_colours_and_adds_attributes() {
        let base = Style::new().fg(Color::RED).bold();
        let top = Style::new().bg(Color::BLUE).underline();
        let s = base.patch(top);
        assert_eq!(s.fg, Some(Color::RED));
        assert_eq!(s.bg, Some(Color::BLUE));
        assert!(s.attrs.contains(Attrs::BOLD.union(Attrs::UNDERLINE)));
    }
}
