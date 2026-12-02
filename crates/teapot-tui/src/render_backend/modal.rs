//! The modal stack (`ModalStack`) and the confirm dialog, by key and by hit test.
//!
//! An overlay (plan 10.1: a confirm dialog, the palette, help, an editor) is
//! a [`Modal`]: it is drawn over the view and, while it is on top of the
//! stack, it gets every key, mouse and paste event first. The app's model
//! holds one [`ModalStack`] and asks it first in `update`:
//!
//! ```ignore
//! match self.modals.handle(&event) {
//!     Routed::ToApp => { /* no overlay open: the view handles the event */ }
//!     Routed::Taken(None) => {}
//!     Routed::Taken(Some(msg)) => return self.update(msg),
//! }
//! ```
//!
//! Escape closes the top modal unless the modal uses Escape itself. While a
//! modal is open, events it ignores go nowhere: the view below never sees a
//! key typed into a dialog. Ticks, Dirty and resizes are not routed here;
//! they always reach the model.
//!
//! Mouse: a modal records its clickable parts with
//! [`Surface::record_hit`] in `view`; the click arrives with
//! [`Mouse::hit`](super::event::Mouse::hit) set. [`Confirm`] does this for
//! its buttons. ftui's own `ModalStack` and `Dialog` are not used: their mouse
//! routing needs a hit grid the 0.7.0 runtime does not provide (spike 2), and
//! a confirm dialog that answers `y`/`n` is simpler written here.
//!
//! Owner: bn-12r.

use std::fmt;

use super::event::{Event, Key, KeyCode, MouseButton, MouseKind};
use super::style::{Role, Style};
use super::surface::{Line, Rect, Span, Surface, Wrap};

/// Fills a modal's background, clearing one- and two-column margins
/// that would otherwise expose fragments of the view underneath.
pub(crate) fn fill_overlay(surface: &mut Surface<'_, '_>, area: Rect, style: Style) {
    let screen = surface.area();
    let backdrop = if !area.is_empty() && screen.width.saturating_sub(area.width) <= 4 {
        Rect::new(screen.x, area.y, screen.width, area.height)
    } else {
        area
    };
    surface.fill(backdrop, style);
}

/// What a modal did with an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled<M> {
    /// Not used. For Escape, the stack then closes the modal; anything else
    /// is dropped.
    Ignored,
    /// Used; the modal stays open.
    Consumed,
    /// Used; stay open and deliver this message to `update`.
    Emit(M),
    /// Close the modal.
    Close,
    /// Close the modal and deliver this message to `update`.
    CloseWith(M),
}

/// An overlay on the modal stack. `M` is the app's message type.
pub trait Modal<M> {
    /// A stable name for the modal (`"confirm"`, `"palette"`): the help and
    /// footer bones use it as the key context, tests use it to see what is
    /// open.
    fn name(&self) -> &'static str;

    /// Handles a key, mouse or paste event while this modal is on top.
    fn handle(&mut self, event: &Event) -> Handled<M>;

    /// Draws the modal over `screen` (the whole surface).
    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect);

    /// The keys this modal handles, as `(chord, hint)`, for the app's footer
    /// (bn-dok4). While the modal is on top the footer lists these and the
    /// stop key, never the keys of the view below, which the modal
    /// swallows. The default is Escape alone: a modal that draws its own key
    /// line inside keeps the footer short.
    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![("Esc".to_owned(), "close")]
    }
}

/// Where [`ModalStack::handle`] sent an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Routed<M> {
    /// No modal is open, or the event is not input: the app handles it.
    ToApp,
    /// A modal took it, and may have produced a message for `update`.
    Taken(Option<M>),
}

/// The open modals, bottom first. See the module docs.
pub struct ModalStack<M> {
    stack: Vec<Box<dyn Modal<M>>>,
}

impl<M> Default for ModalStack<M> {
    fn default() -> Self {
        Self { stack: Vec::new() }
    }
}

impl<M> fmt::Debug for ModalStack<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.stack.iter().map(|m| m.name()))
            .finish()
    }
}

impl<M> ModalStack<M> {
    /// An empty stack.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens `modal` on top.
    pub fn push(&mut self, modal: impl Modal<M> + 'static) {
        self.stack.push(Box::new(modal));
    }

    /// Closes the top modal; returns its name.
    pub fn pop(&mut self) -> Option<&'static str> {
        self.stack.pop().map(|m| m.name())
    }

    /// Whether no modal is open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stack.is_empty()
    }

    /// How many modals are open.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    /// The name of the top modal.
    #[must_use]
    pub fn top(&self) -> Option<&'static str> {
        self.stack.last().map(|m| m.name())
    }

    /// Whether a modal named `name` is open anywhere in the stack.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.stack.iter().any(|m| m.name() == name)
    }

    /// The footer keys of the top modal ([`Modal::footer`]); `None` when no
    /// modal is open.
    #[must_use]
    pub fn footer(&self) -> Option<Vec<(String, &'static str)>> {
        self.stack.last().map(|m| m.footer())
    }

    /// Gives an input event to the top modal. See [`Routed`].
    pub fn handle(&mut self, event: &Event) -> Routed<M> {
        let is_input = matches!(event, Event::Key(_) | Event::Mouse(_) | Event::Paste(_));
        let Some(top) = self.stack.last_mut().filter(|_| is_input) else {
            return Routed::ToApp;
        };
        match top.handle(event) {
            Handled::Ignored => {
                if matches!(event, Event::Key(k) if k.code == KeyCode::Esc) {
                    self.stack.pop();
                }
                Routed::Taken(None)
            }
            Handled::Consumed => Routed::Taken(None),
            Handled::Emit(m) => Routed::Taken(Some(m)),
            Handled::Close => {
                self.stack.pop();
                Routed::Taken(None)
            }
            Handled::CloseWith(m) => {
                self.stack.pop();
                Routed::Taken(Some(m))
            }
        }
    }

    /// Draws every open modal, bottom first, over the whole surface.
    pub fn view(&self, surface: &mut Surface<'_, '_>) {
        let screen = surface.area();
        for m in &self.stack {
            m.view(surface, screen);
        }
    }
}

/// The hit target of [`Confirm`]'s buttons (index 0 is yes, 1 is no).
pub const CONFIRM_BUTTON: &str = "confirm.button";

/// A yes/no question, answered by key or by a click.
///
/// `y` or a click on the first button answers yes; `n`,
/// Escape or the second button answers no; Enter answers the focused button,
/// which starts on no (the safe answer). Left, Right, Tab and Back-Tab move
/// the focus.
pub struct Confirm<M> {
    title: String,
    message: String,
    yes_label: String,
    no_label: String,
    on_yes: Option<M>,
    on_no: Option<M>,
    yes_focused: bool,
    also_yes: Option<char>,
}

impl<M> fmt::Debug for Confirm<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Confirm")
            .field("title", &self.title)
            .field("yes_focused", &self.yes_focused)
            .finish_non_exhaustive()
    }
}

impl<M> Confirm<M> {
    /// Asks `message` under `title`; `on_yes` is delivered to `update` if the
    /// answer is yes.
    #[must_use]
    pub fn new(title: impl Into<String>, message: impl Into<String>, on_yes: M) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            yes_label: "Yes".into(),
            no_label: "No".into(),
            on_yes: Some(on_yes),
            on_no: None,
            yes_focused: false,
            also_yes: None,
        }
    }

    /// A second key that answers yes (`q` on the quit question).
    #[must_use]
    pub const fn also_yes(mut self, key: char) -> Self {
        self.also_yes = Some(key);
        self
    }

    /// Also delivers `on_no` if the answer is no (or Escape).
    #[must_use]
    pub fn on_no(mut self, on_no: M) -> Self {
        self.on_no = Some(on_no);
        self
    }

    /// Button labels other than Yes and No (`"Delete"`, `"Keep"`). The keys
    /// stay `y` and `n`.
    #[must_use]
    pub fn labels(mut self, yes: impl Into<String>, no: impl Into<String>) -> Self {
        self.yes_label = yes.into();
        self.no_label = no.into();
        self
    }

    /// Starts with the yes button focused, for questions where yes is safe.
    #[must_use]
    pub const fn yes_by_default(mut self) -> Self {
        self.yes_focused = true;
        self
    }

    fn answer(&mut self, yes: bool) -> Handled<M> {
        let msg = if yes {
            self.on_yes.take()
        } else {
            self.on_no.take()
        };
        msg.map_or(Handled::Close, Handled::CloseWith)
    }

    fn on_key(&mut self, key: Key) -> Handled<M> {
        match (key.code, key.typed()) {
            (_, Some('y' | 'Y')) => self.answer(true),
            (_, Some(c)) if self.also_yes == Some(c) => self.answer(true),
            (_, Some('n' | 'N')) | (KeyCode::Esc, _) => self.answer(false),
            (KeyCode::Enter, _) => self.answer(self.yes_focused),
            (KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab, _) => {
                self.yes_focused = !self.yes_focused;
                Handled::Consumed
            }
            // Swallow the rest: a key typed into a dialog must not act below.
            _ => Handled::Consumed,
        }
    }

    /// The key line: what `y`, `n`, Escape and Enter do.
    fn key_hint(&self) -> String {
        let yes = self
            .also_yes
            .map_or_else(|| "y".to_owned(), |c| format!("y or {c}"));
        if self.yes_focused {
            format!(
                "{yes} or Enter: {}   n or Esc: {}",
                self.yes_label, self.no_label
            )
        } else {
            format!(
                "{yes}: {}   n, Esc or Enter: {}",
                self.yes_label, self.no_label
            )
        }
    }

    fn button_line(&self) -> (Line<'_>, [u16; 2]) {
        let style = |focused: bool| {
            if focused {
                Role::Selected.style().bold()
            } else {
                Style::new()
            }
        };
        let yes = format!("[ {} ]", self.yes_label);
        let no = format!("[ {} ]", self.no_label);
        let widths = [
            u16::try_from(Span::raw(yes.as_str()).width()).unwrap_or(u16::MAX),
            u16::try_from(Span::raw(no.as_str()).width()).unwrap_or(u16::MAX),
        ];
        let line = Line::from_spans([
            Span::styled(yes, style(self.yes_focused)),
            Span::raw("  "),
            Span::styled(no, style(!self.yes_focused)),
        ]);
        (line, widths)
    }
}

impl<M> Modal<M> for Confirm<M> {
    fn name(&self) -> &'static str {
        "confirm"
    }

    fn handle(&mut self, event: &Event) -> Handled<M> {
        match event {
            Event::Key(key) => self.on_key(*key),
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
                Some(hit) if hit.target == CONFIRM_BUTTON => self.answer(hit.index == 0),
                _ => Handled::Consumed,
            },
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let (buttons, widths) = self.button_line();
        let message = Line::raw(self.message.as_str());
        let longest = message
            .width()
            .max(buttons.width())
            .max(Line::raw(self.key_hint()).width())
            .max(Span::raw(self.title.as_str()).width() + 2);
        let width = u16::try_from(longest + 4)
            .unwrap_or(u16::MAX)
            .clamp(24, screen.width.saturating_sub(4).max(24));
        // Message rows: a rough wrap estimate, at least one.
        let inner_width = usize::from(width.saturating_sub(4)).max(1);
        let message_rows = u16::try_from(message.width().div_ceil(inner_width).max(1)).unwrap_or(1);
        let area = screen.centered(width, message_rows + 6);
        fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, &self.title, Style::new());
        let body = Rect::new(
            inner.x + 1,
            inner.y + 1,
            inner.width.saturating_sub(2),
            message_rows,
        );
        surface.text(body, &[message], Wrap::Word);
        let row = Rect::new(
            inner.x + 1,
            body.bottom() + 1,
            inner.width.saturating_sub(2),
            1,
        );
        surface.line(row, &buttons);
        // bn-3gnn, bn-2e30: say which key does what, and what Enter takes.
        let hint = Rect::new(row.x, row.y + 1, row.width, 1);
        surface.line(hint, &Line::raw(self.key_hint()));
        surface.record_hit(Rect::new(row.x, row.y, widths[0], 1), CONFIRM_BUTTON, 0);
        surface.record_hit(
            Rect::new(row.x + widths[0] + 2, row.y, widths[1], 1),
            CONFIRM_BUTTON,
            1,
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        let yes = self
            .also_yes
            .map_or_else(|| "y".to_owned(), |c| format!("y/{c}"));
        vec![
            (yes, "yes"),
            ("n/Esc".to_owned(), "no"),
            ("Tab".to_owned(), "move"),
            ("Enter".to_owned(), "answer"),
        ]
    }
}

/// A row of buttons (`[ Scan ]  [ Cancel ]`) drawn from `row`'s left, each
/// recorded as region `target` with its index, so a click presses it. The
/// focused button is drawn selected. Returns the columns used.
pub(crate) fn draw_buttons(
    surface: &mut Surface<'_, '_>,
    row: Rect,
    labels: &[&str],
    focused: Option<usize>,
    target: &'static str,
) -> u16 {
    let mut x = row.x;
    for (i, label) in labels.iter().enumerate() {
        let text = format!("[ {label} ]");
        let width = u16::try_from(Span::raw(text.as_str()).width()).unwrap_or(u16::MAX);
        if x.saturating_add(width) > row.right() {
            break;
        }
        let style = if focused == Some(i) {
            Role::Selected.style().bold()
        } else {
            Style::new()
        };
        let rect = Rect::new(x, row.y, width, 1);
        surface.line(rect, &Line::from_spans([Span::styled(text, style)]));
        surface.record_hit(rect, target, i);
        x = x.saturating_add(width + 2);
    }
    x.saturating_sub(row.x)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render_backend::event::{Mods, Mouse};
    use crate::render_backend::surface::Hit;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Msg {
        Yes,
        No,
    }

    fn key(c: char) -> Event {
        Event::Key(Key::char(c))
    }

    fn stack() -> ModalStack<Msg> {
        let mut s = ModalStack::new();
        s.push(Confirm::new("Delete", "Delete 3 flows?", Msg::Yes).on_no(Msg::No));
        s
    }

    #[test]
    fn y_and_n_answer_and_close() {
        let mut s = stack();
        assert_eq!(s.handle(&key('y')), Routed::Taken(Some(Msg::Yes)));
        assert!(s.is_empty());
        let mut s = stack();
        assert_eq!(
            s.handle(&Event::Key(Key::char('N').with(Mods::SHIFT))),
            Routed::Taken(Some(Msg::No))
        );
        assert!(s.is_empty());
    }

    #[test]
    fn enter_answers_the_focused_button_which_starts_on_no() {
        let mut s = stack();
        assert_eq!(
            s.handle(&Event::Key(Key::new(KeyCode::Enter))),
            Routed::Taken(Some(Msg::No))
        );
        let mut s = stack();
        assert_eq!(
            s.handle(&Event::Key(Key::new(KeyCode::Left))),
            Routed::Taken(None)
        );
        assert_eq!(
            s.handle(&Event::Key(Key::new(KeyCode::Enter))),
            Routed::Taken(Some(Msg::Yes))
        );
    }

    #[test]
    fn other_keys_are_swallowed_and_non_input_goes_to_the_app() {
        let mut s = stack();
        assert_eq!(s.handle(&key('q')), Routed::Taken(None));
        assert_eq!(s.top(), Some("confirm"));
        assert_eq!(s.handle(&Event::Tick), Routed::ToApp);
        assert_eq!(s.handle(&Event::Dirty), Routed::ToApp);
        let mut empty: ModalStack<Msg> = ModalStack::new();
        assert_eq!(empty.handle(&key('q')), Routed::ToApp);
    }

    #[test]
    fn a_click_on_a_button_answers() {
        let mut s = stack();
        let mut m = Mouse::new(MouseKind::Down(MouseButton::Left), 5, 5);
        m.hit = Some(Hit {
            target: CONFIRM_BUTTON,
            index: 0,
            rect: Rect::new(5, 5, 7, 1),
        });
        assert_eq!(s.handle(&Event::Mouse(m)), Routed::Taken(Some(Msg::Yes)));
        let mut s = stack();
        let miss = Mouse::new(MouseKind::Down(MouseButton::Left), 0, 0);
        assert_eq!(s.handle(&Event::Mouse(miss)), Routed::Taken(None));
        assert_eq!(s.depth(), 1);
    }

    struct Sticky;
    impl Modal<Msg> for Sticky {
        fn name(&self) -> &'static str {
            "sticky"
        }
        fn handle(&mut self, _: &Event) -> Handled<Msg> {
            Handled::Ignored
        }
        fn view(&self, _: &mut Surface<'_, '_>, _: Rect) {}
    }

    #[test]
    fn escape_closes_a_modal_that_ignores_it() {
        let mut s = ModalStack::new();
        s.push(Sticky);
        assert_eq!(s.handle(&key('x')), Routed::Taken(None));
        assert_eq!(s.depth(), 1);
        assert_eq!(
            s.handle(&Event::Key(Key::new(KeyCode::Esc))),
            Routed::Taken(None)
        );
        assert!(s.is_empty());
    }
}
