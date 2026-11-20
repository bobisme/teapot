//! teapot's own `Event`: key, mouse, resize, tick, engine Dirty.
//!
//! Every input the model sees is one of these. The terminal backend's events
//! are converted here and nowhere else; events teapot has no use for (key
//! releases, IME composition, clipboard replies) are dropped before they
//! reach the model.
//!
//! Mouse events arrive already hit-tested: [`Mouse::hit`] names the region a
//! view recorded at that point during the last frame (see
//! [`super::surface::Surface::record_hit`]).
//!
//! Owner: bn-12r.

use super::surface::Hit;

/// An input to the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A key press (or auto-repeat).
    Key(Key),
    /// A mouse button, drag, move or wheel event.
    Mouse(Mouse),
    /// The terminal changed size. The next frame is drawn at this size.
    Resize {
        /// Columns.
        width: u16,
        /// Rows.
        height: u16,
    },
    /// Text pasted with bracketed paste, as one piece.
    Paste(String),
    /// The terminal gained (`true`) or lost focus.
    Focus(bool),
    /// The tick set with [`super::program::Cmd::Tick`] elapsed.
    Tick,
    /// The engine bridge's view store changed (bn-3tu). At most one is in
    /// flight; the model acknowledges it before reading the store.
    Dirty,
}

/// A key and the modifiers held with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    /// Which key.
    pub code: KeyCode,
    /// Modifiers held.
    pub mods: Mods,
}

impl Key {
    /// A key with no modifiers.
    #[must_use]
    pub const fn new(code: KeyCode) -> Self {
        Self {
            code,
            mods: Mods::NONE,
        }
    }

    /// A character key with no modifiers.
    #[must_use]
    pub const fn char(c: char) -> Self {
        Self::new(KeyCode::Char(c))
    }

    /// Control plus a character (`Key::ctrl('c')`).
    #[must_use]
    pub const fn ctrl(c: char) -> Self {
        Self {
            code: KeyCode::Char(c),
            mods: Mods::CTRL,
        }
    }

    /// The same key with these modifiers added.
    #[must_use]
    pub const fn with(mut self, mods: Mods) -> Self {
        self.mods = self.mods.union(mods);
        self
    }

    /// The character typed, if this is a character key without Control or
    /// Alt. Shift is allowed (terminals report `Q` with or without it).
    #[must_use]
    pub const fn typed(self) -> Option<char> {
        match self.code {
            KeyCode::Char(c)
                if !self.mods.contains(Mods::CTRL) && !self.mods.contains(Mods::ALT) =>
            {
                Some(c)
            }
            _ => None,
        }
    }
}

/// Which key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyCode {
    /// A character.
    Char(char),
    /// Enter.
    Enter,
    /// Escape.
    Esc,
    /// Backspace.
    Backspace,
    /// Tab.
    Tab,
    /// Shift+Tab.
    BackTab,
    /// Delete.
    Delete,
    /// Insert.
    Insert,
    /// Home.
    Home,
    /// End.
    End,
    /// Page Up.
    PageUp,
    /// Page Down.
    PageDown,
    /// Up arrow.
    Up,
    /// Down arrow.
    Down,
    /// Left arrow.
    Left,
    /// Right arrow.
    Right,
    /// A function key, `F(1)` to `F(24)`.
    F(u8),
}

/// Modifier keys, as a set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Mods(u8);

impl Mods {
    /// None.
    pub const NONE: Self = Self(0);
    /// Shift.
    pub const SHIFT: Self = Self(1);
    /// Alt (Option).
    pub const ALT: Self = Self(1 << 1);
    /// Control.
    pub const CTRL: Self = Self(1 << 2);
    /// Super (Command, Windows key).
    pub const SUPER: Self = Self(1 << 3);

    /// Both sets together.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every modifier of `other` is in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether no modifier is held.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// A mouse event at a cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mouse {
    /// What happened.
    pub kind: MouseKind,
    /// Column, from 0 at the left.
    pub x: u16,
    /// Row, from 0 at the top.
    pub y: u16,
    /// Modifiers held.
    pub mods: Mods,
    /// The topmost region recorded at `(x, y)` in the last frame drawn, if
    /// any. Filled in by the program before `update` sees the event.
    pub hit: Option<Hit>,
}

impl Mouse {
    /// A mouse event with no modifiers and no hit (the program fills `hit`).
    #[must_use]
    pub const fn new(kind: MouseKind, x: u16, y: u16) -> Self {
        Self {
            kind,
            x,
            y,
            mods: Mods::NONE,
            hit: None,
        }
    }

    /// Whether this event hit the region `target` (any index).
    #[must_use]
    pub fn hits(&self, target: &str) -> bool {
        self.hit.as_ref().is_some_and(|h| h.target == target)
    }
}

/// What a mouse event was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseKind {
    /// A button went down.
    Down(MouseButton),
    /// A button came up.
    Up(MouseButton),
    /// Moved with a button held.
    Drag(MouseButton),
    /// Moved with no button held.
    Moved,
    /// Wheel up.
    ScrollUp,
    /// Wheel down.
    ScrollDown,
    /// Wheel left.
    ScrollLeft,
    /// Wheel right.
    ScrollRight,
}

/// A mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    /// Left.
    Left,
    /// Right.
    Right,
    /// Middle.
    Middle,
}

use ftui_core::event as fe;

const fn mods_from_ftui(m: fe::Modifiers) -> Mods {
    let mut out = Mods::NONE;
    if m.contains(fe::Modifiers::SHIFT) {
        out = out.union(Mods::SHIFT);
    }
    if m.contains(fe::Modifiers::ALT) {
        out = out.union(Mods::ALT);
    }
    if m.contains(fe::Modifiers::CTRL) {
        out = out.union(Mods::CTRL);
    }
    if m.contains(fe::Modifiers::SUPER) {
        out = out.union(Mods::SUPER);
    }
    out
}

fn mods_to_ftui(m: Mods) -> fe::Modifiers {
    let mut out = fe::Modifiers::NONE;
    for (ours, theirs) in [
        (Mods::SHIFT, fe::Modifiers::SHIFT),
        (Mods::ALT, fe::Modifiers::ALT),
        (Mods::CTRL, fe::Modifiers::CTRL),
        (Mods::SUPER, fe::Modifiers::SUPER),
    ] {
        if m.contains(ours) {
            out |= theirs;
        }
    }
    out
}

const fn code_from_ftui(code: fe::KeyCode) -> Option<KeyCode> {
    Some(match code {
        fe::KeyCode::Char(c) => KeyCode::Char(c),
        fe::KeyCode::Enter => KeyCode::Enter,
        fe::KeyCode::Escape => KeyCode::Esc,
        fe::KeyCode::Backspace => KeyCode::Backspace,
        fe::KeyCode::Tab => KeyCode::Tab,
        fe::KeyCode::BackTab => KeyCode::BackTab,
        fe::KeyCode::Delete => KeyCode::Delete,
        fe::KeyCode::Insert => KeyCode::Insert,
        fe::KeyCode::Home => KeyCode::Home,
        fe::KeyCode::End => KeyCode::End,
        fe::KeyCode::PageUp => KeyCode::PageUp,
        fe::KeyCode::PageDown => KeyCode::PageDown,
        fe::KeyCode::Up => KeyCode::Up,
        fe::KeyCode::Down => KeyCode::Down,
        fe::KeyCode::Left => KeyCode::Left,
        fe::KeyCode::Right => KeyCode::Right,
        fe::KeyCode::F(n) => KeyCode::F(n),
        _ => return None,
    })
}

const fn code_to_ftui(code: KeyCode) -> fe::KeyCode {
    match code {
        KeyCode::Char(c) => fe::KeyCode::Char(c),
        KeyCode::Enter => fe::KeyCode::Enter,
        KeyCode::Esc => fe::KeyCode::Escape,
        KeyCode::Backspace => fe::KeyCode::Backspace,
        KeyCode::Tab => fe::KeyCode::Tab,
        KeyCode::BackTab => fe::KeyCode::BackTab,
        KeyCode::Delete => fe::KeyCode::Delete,
        KeyCode::Insert => fe::KeyCode::Insert,
        KeyCode::Home => fe::KeyCode::Home,
        KeyCode::End => fe::KeyCode::End,
        KeyCode::PageUp => fe::KeyCode::PageUp,
        KeyCode::PageDown => fe::KeyCode::PageDown,
        KeyCode::Up => fe::KeyCode::Up,
        KeyCode::Down => fe::KeyCode::Down,
        KeyCode::Left => fe::KeyCode::Left,
        KeyCode::Right => fe::KeyCode::Right,
        KeyCode::F(n) => fe::KeyCode::F(n),
    }
}

const fn button_from_ftui(b: fe::MouseButton) -> MouseButton {
    match b {
        fe::MouseButton::Left => MouseButton::Left,
        fe::MouseButton::Right => MouseButton::Right,
        fe::MouseButton::Middle => MouseButton::Middle,
    }
}

const fn button_to_ftui(b: MouseButton) -> fe::MouseButton {
    match b {
        MouseButton::Left => fe::MouseButton::Left,
        MouseButton::Right => fe::MouseButton::Right,
        MouseButton::Middle => fe::MouseButton::Middle,
    }
}

const fn mouse_kind_from_ftui(k: fe::MouseEventKind) -> MouseKind {
    match k {
        fe::MouseEventKind::Down(b) => MouseKind::Down(button_from_ftui(b)),
        fe::MouseEventKind::Up(b) => MouseKind::Up(button_from_ftui(b)),
        fe::MouseEventKind::Drag(b) => MouseKind::Drag(button_from_ftui(b)),
        fe::MouseEventKind::Moved => MouseKind::Moved,
        fe::MouseEventKind::ScrollUp => MouseKind::ScrollUp,
        fe::MouseEventKind::ScrollDown => MouseKind::ScrollDown,
        fe::MouseEventKind::ScrollLeft => MouseKind::ScrollLeft,
        fe::MouseEventKind::ScrollRight => MouseKind::ScrollRight,
    }
}

pub(in crate::render_backend) const fn mouse_kind_to_ftui(k: MouseKind) -> fe::MouseEventKind {
    match k {
        MouseKind::Down(b) => fe::MouseEventKind::Down(button_to_ftui(b)),
        MouseKind::Up(b) => fe::MouseEventKind::Up(button_to_ftui(b)),
        MouseKind::Drag(b) => fe::MouseEventKind::Drag(button_to_ftui(b)),
        MouseKind::Moved => fe::MouseEventKind::Moved,
        MouseKind::ScrollUp => fe::MouseEventKind::ScrollUp,
        MouseKind::ScrollDown => fe::MouseEventKind::ScrollDown,
        MouseKind::ScrollLeft => fe::MouseEventKind::ScrollLeft,
        MouseKind::ScrollRight => fe::MouseEventKind::ScrollRight,
    }
}

/// A key as ftui's key event (for adapters such as the keymap, bn-1vd).
pub(in crate::render_backend) fn key_to_ftui(key: Key) -> fe::KeyEvent {
    fe::KeyEvent::new(code_to_ftui(key.code)).with_modifiers(mods_to_ftui(key.mods))
}

/// A key from ftui's key event; `None` for releases and keys teapot does not use.
pub(in crate::render_backend) fn key_from_ftui(k: &fe::KeyEvent) -> Option<Key> {
    if k.kind == fe::KeyEventKind::Release {
        return None;
    }
    Some(Key {
        code: code_from_ftui(k.code)?,
        mods: mods_from_ftui(k.modifiers),
    })
}

/// ftui's event as teapot's, without a hit (the program adds it). `None` for
/// events teapot drops.
pub(in crate::render_backend) fn from_ftui(event: &fe::Event) -> Option<Event> {
    Some(match event {
        fe::Event::Key(k) => Event::Key(key_from_ftui(k)?),
        fe::Event::Mouse(m) => Event::Mouse(Mouse {
            kind: mouse_kind_from_ftui(m.kind),
            x: m.x,
            y: m.y,
            mods: mods_from_ftui(m.modifiers),
            hit: None,
        }),
        fe::Event::Resize { width, height } => Event::Resize {
            width: *width,
            height: *height,
        },
        fe::Event::Paste(p) => Event::Paste(p.text.clone()),
        fe::Event::Focus(f) => Event::Focus(*f),
        fe::Event::Tick => Event::Tick,
        fe::Event::Ime(_) | fe::Event::Clipboard(_) => return None,
    })
}

/// teapot's event as ftui's, for injecting into the simulator. `None` for
/// [`Event::Dirty`], which no terminal produces (it is sent as a message).
pub(in crate::render_backend) fn to_ftui(event: &Event) -> Option<fe::Event> {
    Some(match event {
        Event::Key(k) => fe::Event::Key(key_to_ftui(*k)),
        Event::Mouse(m) => fe::Event::Mouse(
            fe::MouseEvent::new(mouse_kind_to_ftui(m.kind), m.x, m.y)
                .with_modifiers(mods_to_ftui(m.mods)),
        ),
        Event::Resize { width, height } => fe::Event::Resize {
            width: *width,
            height: *height,
        },
        Event::Paste(text) => fe::Event::Paste(fe::PasteEvent::bracketed(text.clone())),
        Event::Focus(f) => fe::Event::Focus(*f),
        Event::Tick => fe::Event::Tick,
        Event::Dirty => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_releases_are_dropped() {
        for key in [
            Key::char('q'),
            Key::ctrl('c'),
            Key::new(KeyCode::Esc),
            Key::new(KeyCode::F(5)).with(Mods::SHIFT),
            Key::new(KeyCode::BackTab),
        ] {
            let back = from_ftui(&fe::Event::Key(key_to_ftui(key)));
            assert_eq!(back, Some(Event::Key(key)));
        }
        let release =
            fe::KeyEvent::new(fe::KeyCode::Char('x')).with_kind(fe::KeyEventKind::Release);
        assert_eq!(from_ftui(&fe::Event::Key(release)), None);
    }

    #[test]
    fn typed_ignores_shift_but_not_control() {
        assert_eq!(Key::char('Q').with(Mods::SHIFT).typed(), Some('Q'));
        assert_eq!(Key::ctrl('c').typed(), None);
        assert_eq!(Key::new(KeyCode::Enter).typed(), None);
    }

    #[test]
    fn mouse_and_paste_round_trip() {
        let m = Event::Mouse(Mouse::new(MouseKind::Down(MouseButton::Left), 3, 4));
        assert_eq!(to_ftui(&m).and_then(|e| from_ftui(&e)), Some(m));
        let p = Event::Paste("a\nb".into());
        assert_eq!(to_ftui(&p).and_then(|e| from_ftui(&e)), Some(p));
        assert_eq!(to_ftui(&Event::Dirty), None);
    }
}
