//! bn-y6tby: text that is hard to measure (wide, emoji, combining, control
//! bytes) in the places that measure it themselves: the completion popover
//! (its width and its escaping) and the chrome that counts a label.
//!
//! The jobs outcome column, the session offer subject and a wrapped overlay
//! have their tests beside their rigs (`jobs_view`, `session_offer`,
//! `m5_path`). A test here draws the part alone in a simulator and reads the
//! frame the terminal would get.

use teapot_tui::overlays::completion::{Candidate, Popover};
use teapot_tui::render_backend::{Cmd, Event, Model, Rect, Simulator, Surface};

use super::support::{HARD_TEXT, assert_no_control};

/// Draws a popover as an overlay would, above row 10 at column 40 of a
/// 60-column screen: it only fits when its width is right, since the draw
/// moves it left by the width it computed.
struct Drawn(Popover);

enum Msg {
    Event,
}

impl From<Event> for Msg {
    fn from(_: Event) -> Self {
        Self::Event
    }
}

impl Model for Drawn {
    type Msg = Msg;

    fn update(&mut self, _: Msg) -> Cmd<Msg> {
        Cmd::None
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        self.0.draw(surface, Rect::new(0, 10, 60, 1), 40);
    }
}

#[test]
fn the_completion_popover_is_as_wide_as_its_text_in_columns() {
    // One candidate per hard text: label and note both hard.
    let items = HARD_TEXT[..3]
        .iter()
        .map(|text| Candidate::new(*text, "x").detail(*text))
        .collect();
    let mut sim = Simulator::new(Drawn(Popover::new(items)));
    let screen = sim.screen(60, 14);
    assert_no_control(&screen, "the popover");
    // Wide, emoji and combining labels show whole, with their note after
    // them: the popover is as wide as the widest row in columns, so the draw
    // moves it far enough left.
    for text in &HARD_TEXT[..3] {
        let both = format!("{text}  {text}");
        assert!(
            screen.contains(&both),
            "{text:?} cut by a popover too narrow:\n{}",
            screen.text()
        );
    }
}

#[test]
fn the_completion_popover_shows_control_bytes_as_escapes() {
    let items = vec![
        Candidate::new(HARD_TEXT[3], "x").detail(HARD_TEXT[3]),
        Candidate::new("plain", "x"),
    ];
    let mut sim = Simulator::new(Drawn(Popover::new(items)));
    let screen = sim.screen(100, 14);
    assert_no_control(&screen, "the popover");
    // The bytes are named, in the label and in the note.
    let text = screen.text();
    assert!(
        text.matches("\\x1b").count() + text.matches("\\u{1b}").count() >= 4,
        "{text}"
    );
    assert!(
        text.contains("202e") && text.contains("200b"),
        "hidden characters are named: {text}"
    );
}

/// The backstop: whatever a draw is given, the terminal's buffer holds no
/// control or hidden character. A site that forgets to escape loses the
/// text's meaning (the bytes vanish unseen), but never moves the cursor.
#[test]
fn the_buffer_holds_no_control_byte_even_from_an_unescaped_draw() {
    use teapot_tui::render_backend::{Line, Style};
    struct Raw;
    impl Model for Raw {
        type Msg = Msg;
        fn update(&mut self, _: Msg) -> Cmd<Msg> {
            Cmd::None
        }
        fn view(&self, surface: &mut Surface<'_, '_>) {
            for (y, text) in (0u16..).zip(HARD_TEXT) {
                surface.line(Rect::new(0, y, 60, 1), &Line::styled(text, Style::new()));
            }
        }
    }
    let mut sim = Simulator::new(Raw);
    assert_no_control(&sim.screen(60, 6), "an unescaped draw");
}
