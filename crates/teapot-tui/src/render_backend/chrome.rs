//! The frame's parts that are not a view: the tabs bar, the status line and a
//! stack of toasts.
//!
//! These draw straight on the [`Surface`] from teapot types. frankentui's
//! `Tabs`, `StatusLine` and `NotificationQueue` (spike 2) need a `&str`
//! borrowed per item, a `StatefulWidget` call and a `tick(dt)`; teapot keeps
//! its own queue and timing (`shell::toasts`) and needs only the drawing, so
//! no ftui type is involved here. A move to another backend stays in this
//! file.
//!
//! Owner: bn-2kd.

use super::style::Role;
use super::surface::{Line, Rect, Span, Surface};

/// Draws `titles` as a tabs bar in `area`, `selected` in the accent role,
/// and records each tab as a clickable region `target` with the tab's index.
pub fn tabs(
    surface: &mut Surface<'_, '_>,
    area: Rect,
    titles: &[&str],
    selected: usize,
    target: &'static str,
) {
    let mut x = area.x;
    for (index, title) in titles.iter().enumerate() {
        let text = format!(" {title} ");
        let width = u16::try_from(text.chars().count()).unwrap_or(u16::MAX);
        let rect = Rect::new(x, area.y, width, 1).intersection(area);
        if rect.is_empty() {
            break;
        }
        let role = if index == selected {
            Role::Selected
        } else {
            Role::Muted
        };
        surface.line(rect, &Line::from_spans([Span::role(text, role)]));
        surface.record_hit(rect, target, index);
        x = x.saturating_add(width);
        // A separator between tabs, where there is room.
        if index + 1 < titles.len() && x < area.right() {
            surface.print(x, area.y, "│", Role::Border.style());
            x = x.saturating_add(1);
        }
    }
}

/// Draws `toasts` (role, text) one per row, the newest at the bottom, each
/// right-aligned in `area` and no wider than `max_width`. Nothing is drawn
/// outside `area`.
pub fn toast_stack(
    surface: &mut Surface<'_, '_>,
    area: Rect,
    toasts: &[(Role, &str)],
    max_width: u16,
) {
    let shown = toasts.len().min(usize::from(area.height));
    let skip = toasts.len() - shown;
    let Ok(rows) = u16::try_from(shown) else {
        return;
    };
    for (n, (role, text)) in toasts.iter().skip(skip).enumerate() {
        let Ok(n) = u16::try_from(n) else { break };
        let want = u16::try_from(text.chars().count() + 2).unwrap_or(u16::MAX);
        let width = want.min(max_width).min(area.width);
        let y = area.bottom() - rows + n;
        let rect = Rect::new(area.right() - width, y, width, 1);
        surface.line(
            rect,
            &Line::from_spans([Span::styled(format!(" {text} "), role.style().reverse())]),
        );
    }
}
