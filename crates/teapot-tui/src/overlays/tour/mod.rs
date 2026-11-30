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
            18.min(screen.height.saturating_sub(2)),
        );
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Tour", Style::new());
        let labels = [
            "Intercept login: i / teapot intercept queue resume ID --set form:next=/app/messages",
            "Replay order: e / teapot flows replay ID --set json:items[0].qty=-1",
            "Compare access: 4 then a / teapot authz compare FILTER --sessions bob,anon --wait",
            "Scan a form: a / teapot scan start URL --wait --yes",
            "Race coupon: : / teapot flows race ID --times 20 --once --yes",
            "Read + export: 5 / teapot findings show ID; teapot findings export -o FILE",
        ];
        let mut rows: Vec<String> = labels
            .iter()
            .zip(self.0.completed())
            .map(|(label, done)| format!("[{}] {label}", if done { "x" } else { " " }))
            .collect();
        if let Some(url) = self.0.demo_url() {
            rows.insert(0, format!("Practice app: {url}"));
        }
        rows.push("Esc or t: close; Ctrl-P then tour: reopen".to_owned());
        let lines: Vec<Line<'_>> = rows
            .iter()
            .map(|row| Line::from_spans([Span::raw(row.as_str())]))
            .collect();
        surface.text(inner, &lines, Wrap::Word);
    }
}
