//! bn-2tug: Demo checklist overlay and progress from engine events.

// M6 (notes/m6-layout.md): ownership in each module.
pub mod items;
pub mod progress;

use crate::app::{App, Msg};
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, Rect, Span, Style, Surface, Wrap,
};

/// Open the project tour.
pub const OPEN: &str = "tour.open";

/// Opens the tour only when it is enabled for this project.
pub fn open(app: &mut App) -> Cmd<Msg> {
    if app.tour.enabled() {
        app.open(Tour(app.tour.clone()));
    }
    Cmd::None
}

#[derive(Debug)]
struct Tour(progress::TourHandle);

impl Modal<Msg> for Tour {
    fn name(&self) -> &'static str {
        "tour"
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) if key.code == KeyCode::Esc || key.typed() == Some('t') => {
                Handled::Close
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let area = screen.centered(
            76.min(screen.width.saturating_sub(2)),
            13.min(screen.height.saturating_sub(2)),
        );
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Tour", Style::new());
        let labels = [
            "Intercept login: i opens the queue. A types a rule filter.",
            "Replay order: e opens the request editor.",
            "Compare access: 4 opens Sessions. a opens Compare.",
            "Scan a form: a opens the Scan dialog from Flows.",
            "Race coupon: see the demo guide.",
            "Read and export: 5 opens Findings.",
        ];
        let mut rows: Vec<String> = labels
            .iter()
            .zip(self.0.completed())
            .map(|(label, done)| format!("[{}] {label}", if done { "x" } else { " " }))
            .collect();
        if let Some(url) = self.0.demo_url() {
            rows.insert(0, format!("Practice app: {url}"));
        }
        if let Some(proxy) = self.0.demo_proxy() {
            rows.insert(1, format!("Browser proxy: {proxy}"));
        }
        rows.push("Walkthrough: teapot guide demo".to_owned());
        rows.push("Esc or t closes. Ctrl+P and search for tour to reopen.".to_owned());
        let lines: Vec<Line<'_>> = rows
            .iter()
            .map(|row| Line::from_spans([Span::raw(row.as_str())]))
            .collect();
        surface.text(inner, &lines, Wrap::Word);
    }
}
