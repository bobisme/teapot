//! The note shown while `sessions capture NAME --wait` waits for a login.
//!
//! The command answers only when a login is seen or its timeout passes, so
//! without this the screen shows nothing for up to two minutes. The note
//! names the session and the time limit, and says what to do (log in through
//! the proxy). The answer closes it ([`super::on_done`]); Esc closes it
//! early, which stops the TUI's waiting and nothing else: the engine's wait
//! runs to its own timeout.
//!
//! Owner: bn-29ty.

use teapot_api::commands::sessions_capture::WAIT_DEFAULT_SECS;

use crate::app::Msg;
use crate::app::client::Call;
use crate::render_backend::grid::fit;
use crate::render_backend::{
    Event, Handled, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface, Wrap,
};

/// The note's name on the modal stack.
pub const NAME: &str = "waiting";

/// Longest session name shown.
const NAME_CHARS: usize = 64;

/// The note for `call`, when `call` is a `sessions capture --wait`.
#[must_use]
pub fn for_call(call: &Call) -> Option<Waiting> {
    if call.command != "sessions.capture" || call.args["wait"] != serde_json::json!(true) {
        return None;
    }
    let name = call.args["name"].as_str().unwrap_or("the session");
    let seconds = call.args["timeout"].as_u64().unwrap_or(WAIT_DEFAULT_SECS);
    Some(Waiting {
        name: fit(name, NAME_CHARS, None).trim_end().to_owned(),
        seconds,
    })
}

/// The note. See the module docs.
#[derive(Debug)]
pub struct Waiting {
    name: String,
    seconds: u64,
}

impl Modal<Msg> for Waiting {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) if key.code == KeyCode::Esc => Handled::Close,
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = screen.width.saturating_sub(4).clamp(24, 72);
        let area = screen.centered(width, 8);
        surface.fill(area, Style::new());
        let inner = surface.panel(area, "Waiting for a login", Style::new());
        let text_area = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        let lines = [
            Line::from_spans([Span::role(
                format!("waiting for a login as {}", self.name),
                Role::Text,
            )]),
            Line::from_spans([Span::role(
                format!(
                    "Log in through the proxy now: the first login seen is captured. \
                     The wait ends after {} s.",
                    self.seconds
                ),
                Role::Muted,
            )]),
            Line::from_spans([Span::role(
                "Esc: stop waiting here (the engine's wait runs to its end).",
                Role::Muted,
            )]),
        ];
        surface.text(text_area, &lines, Wrap::Word);
    }
}
