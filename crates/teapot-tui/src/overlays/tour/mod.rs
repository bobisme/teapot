//! bn-2tug: Demo checklist overlay and progress from engine events.
//!
//! bn-3ax5: the checklist is docked at the bottom of the view and never
//! takes a key, so the keys its steps name (`i`, `e`, `4`, `a`, `5`) work
//! while it is shown. `t` shows it as a panel (the checklist and the next
//! step), then as one line, then hides it. The panel needs room: when the
//! view would keep fewer than [`MIN_VIEW_ROWS`] rows it is drawn as the
//! line. `T` opens every step in full as a dialog (it takes the keys until
//! Esc, `t` or `T` closes it).

// M6 (notes/m6-layout.md): ownership in each module.
pub mod items;
pub mod progress;

use std::cell::Cell;
use std::fmt::Write as _;

use crate::app::{App, Msg};
use crate::render_backend::grid::fit;
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface, Wrap,
};
use crate::shell::toasts::Level;
use progress::{Dock, TourHandle};

/// Show the tour as a panel, as one line, or hide it (`t`).
pub const OPEN: &str = "tour.open";
/// The help of [`OPEN`].
pub const OPEN_HELP: &str = "Show the project tour as a panel, as one line, or hide it";
/// Read every tour step in full (`T`).
pub const READ: &str = "tour.read";
/// The help of [`READ`].
pub const READ_HELP: &str = "Open the project tour: every step in full";

/// Rows the view keeps under a docked panel; with fewer the tour is one line.
pub const MIN_VIEW_ROWS: u16 = 8;

/// `t`: the panel, then one line, then hidden.
pub fn open(app: &mut App) -> Cmd<Msg> {
    if app.tour.enabled() {
        if app.overlays().top() == Some(NAME) {
            app.close_overlay(NAME);
            return Cmd::None;
        }
        if app.tour.cycle_dock() == Dock::Hidden {
            app.toast(Level::Info, "Tour hidden: t shows it again");
        }
    }
    Cmd::None
}

/// `T`: every step in full, as a dialog.
pub fn read(app: &mut App) -> Cmd<Msg> {
    if app.tour.enabled() && app.overlays().top() != Some(NAME) {
        app.open(Tour {
            handle: app.tour.clone(),
            scroll: 0,
            height: Cell::new(1),
            width: Cell::new(80),
        });
    }
    Cmd::None
}

/// The name of the full tour dialog.
pub const NAME: &str = "tour";

fn done_count(done: [bool; 6]) -> usize {
    done.iter().filter(|d| **d).count()
}

fn next_step(done: [bool; 6]) -> Option<usize> {
    done.iter().position(|d| !d)
}

/// The rows the panel needs at `width` columns.
fn panel_lines(handle: &TourHandle, width: u16) -> Vec<(String, Role)> {
    let width = usize::from(width).max(1);
    let done = handle.completed();
    let origin = items::origin(handle.demo_url().as_deref());
    let mut lines = vec![(
        format!(
            "Tour {}/6 done   t: one line   T: every step",
            done_count(done)
        ),
        Role::Header,
    )];
    let cell = 21;
    let per_row = (width / cell).clamp(1, 3);
    for row in items::STEPS.chunks(per_row).enumerate() {
        let (r, steps) = row;
        let mut text = String::new();
        for (c, step) in steps.iter().enumerate() {
            let i = r * per_row + c;
            let mark = if done[i] { 'x' } else { ' ' };
            let _ = write!(text, "{:<cell$}", format!("[{mark}] {}", step.title));
        }
        lines.push((text.trim_end().to_owned(), Role::Text));
    }
    match next_step(done) {
        Some(i) => {
            let step = items::STEPS[i];
            let mut first = true;
            for how in step.how {
                let text = items::filled(how, &origin);
                let text = if first {
                    format!("Next, {}: {text}", step.title)
                } else {
                    text
                };
                first = false;
                lines.extend(
                    items::wrap(&text, width)
                        .into_iter()
                        .map(|l| (l, Role::Accent)),
                );
            }
        }
        None => lines.push((
            "Every step is done. teapot guide demo has the full walkthrough.".to_owned(),
            Role::Success,
        )),
    }
    let mut addresses = Vec::new();
    if let Some(url) = handle.demo_url() {
        addresses.push(format!("Practice app: {url}"));
    }
    if let Some(proxy) = handle.demo_proxy() {
        addresses.push(format!("Browser proxy: {proxy}"));
    }
    if !addresses.is_empty() {
        lines.push((addresses.join("   "), Role::Muted));
    }
    lines
}

/// The one line: the count, the keys and the next step.
fn one_line(handle: &TourHandle) -> String {
    let done = handle.completed();
    let origin = items::origin(handle.demo_url().as_deref());
    let next = next_step(done).map_or_else(
        || "every step is done".to_owned(),
        |i| {
            let step = items::STEPS[i];
            let how = step
                .how
                .first()
                .map_or_default(|h| items::filled(h, &origin));
            format!("Next, {}: {how}", step.title)
        },
    );
    format!(
        "Tour {}/6 (t: hide, T: every step)  {next}",
        done_count(done)
    )
}

/// bn-3ax5: the rows the docked tour takes from the bottom of `body`, and
/// what to draw there; `body` loses them. `None` when it is hidden or off.
pub(crate) fn dock_area(handle: &TourHandle, body: &mut Rect) -> Option<(Rect, Dock)> {
    if !handle.enabled() || body.height < 2 {
        return None;
    }
    let mut dock = handle.dock();
    if dock == Dock::Panel {
        let rows = u16::try_from(panel_lines(handle, body.width).len()).unwrap_or(u16::MAX);
        if body.height >= rows.saturating_add(MIN_VIEW_ROWS) {
            body.height -= rows;
            return Some((Rect::new(body.x, body.bottom(), body.width, rows), dock));
        }
        dock = Dock::Line;
    }
    if dock == Dock::Line {
        body.height -= 1;
        return Some((Rect::new(body.x, body.bottom(), body.width, 1), dock));
    }
    None
}

/// Draws the docked tour in `area` (from [`dock_area`]).
pub(crate) fn draw_dock(
    handle: &TourHandle,
    surface: &mut Surface<'_, '_>,
    area: Rect,
    dock: Dock,
) {
    surface.fill(area, Style::new());
    let width = usize::from(area.width);
    match dock {
        Dock::Panel => {
            for (i, (text, role)) in panel_lines(handle, area.width).iter().enumerate() {
                let y = area.y + u16::try_from(i).unwrap_or(u16::MAX);
                if y >= area.bottom() {
                    break;
                }
                let text = if i == 0 {
                    // The panel's top edge: its title on a rule.
                    let title = format!("── {text} ");
                    let rest = width.saturating_sub(Span::raw(title.as_str()).width());
                    format!("{title}{}", "─".repeat(rest))
                } else {
                    text.clone()
                };
                surface.line(
                    Rect::new(area.x, y, area.width, 1),
                    &Line::from_spans([Span::role(fit(&text, width, None), *role)]),
                );
            }
        }
        Dock::Line => surface.line(
            Rect::new(area.x, area.y, area.width, 1),
            &Line::from_spans([Span::role(
                fit(&one_line(handle), width, None),
                Role::Accent,
            )]),
        ),
        Dock::Hidden => {}
    }
}

/// Every step in full, as a dialog (`T`).
#[derive(Debug)]
struct Tour {
    handle: TourHandle,
    scroll: usize,
    height: Cell<usize>,
    width: Cell<usize>,
}

impl Tour {
    /// The rows at `width` columns; a step's lines are wrapped under it.
    fn lines(&self, width: usize) -> Vec<(String, Role)> {
        let done = self.handle.completed();
        let origin = items::origin(self.handle.demo_url().as_deref());
        let mut rows = Vec::new();
        if let Some(url) = self.handle.demo_url() {
            rows.push((format!("Practice app: {url}"), Role::Text));
        }
        if let Some(proxy) = self.handle.demo_proxy() {
            rows.push((format!("Browser proxy: {proxy}"), Role::Text));
        }
        for (step, done) in items::STEPS.iter().zip(done) {
            rows.push((
                format!("[{}] {}", if done { "x" } else { " " }, step.title),
                Role::Header,
            ));
            for how in step.how {
                let text = items::filled(how, &origin);
                for line in items::wrap(&text, width.saturating_sub(4)) {
                    rows.push((format!("    {line}"), Role::Text));
                }
            }
        }
        if origin == "ORIGIN" {
            rows.push((
                "ORIGIN is the practice app's address: teapot demo prints it.".to_owned(),
                Role::Muted,
            ));
        }
        rows.push(("Walkthrough: teapot guide demo".to_owned(), Role::Muted));
        rows
    }
}

impl Modal<Msg> for Tour {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key)
                if key.code == KeyCode::Esc || matches!(key.typed(), Some('t' | 'T')) =>
            {
                Handled::Close
            }
            Event::Key(key) if key.code == KeyCode::Down || key.typed() == Some('j') => {
                let max = self
                    .lines(self.width.get())
                    .len()
                    .saturating_sub(self.height.get());
                self.scroll = (self.scroll + 1).min(max);
                Handled::Consumed
            }
            Event::Key(key) if key.code == KeyCode::Up || key.typed() == Some('k') => {
                self.scroll = self.scroll.saturating_sub(1);
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = 96.min(screen.width.saturating_sub(4));
        let text_width = usize::from(width.saturating_sub(2)).max(1);
        self.width.set(text_width);
        let lines = self.lines(text_width);
        let rows: usize = lines
            .iter()
            .map(|(l, _)| Span::raw(l.as_str()).width().div_ceil(text_width).max(1))
            .sum();
        let wanted = u16::try_from(rows + 3).unwrap_or(u16::MAX);
        let area = screen.centered(width, wanted.min(screen.height.saturating_sub(2)));
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Tour", Style::new());
        let text_area = Rect::new(
            inner.x,
            inner.y,
            inner.width,
            inner.height.saturating_sub(1),
        );
        self.height.set(usize::from(text_area.height));
        let shown: Vec<Line<'_>> = lines
            .iter()
            .skip(self.scroll)
            .map(|(row, role)| Line::from_spans([Span::role(row.as_str(), *role)]))
            .collect();
        surface.text(text_area, &shown, Wrap::Word);
        let keys = "Esc, t or T closes   Up/Down scroll";
        surface.line(
            inner.row(inner.height.saturating_sub(1)),
            &Line::from_spans([Span::role(keys, Role::Muted)]),
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![("j/k".to_owned(), "scroll"), ("Esc".to_owned(), "close")]
    }
}
