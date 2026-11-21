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

/// Draws a stack of toasts, the newest at the bottom.
///
/// `toasts` are (role, lines), already wrapped by `shell::toasts::layout` to
/// fit `max_width` less the two padding columns. Each is right-aligned in `area`, its lines padded to one
/// width. When the stack is taller than `area`, the oldest toasts go first (a toast
/// is never drawn in part, unless it alone is taller than `area`). Nothing is
/// drawn outside `area`.
pub fn toast_stack(
    surface: &mut Surface<'_, '_>,
    area: Rect,
    toasts: &[(Role, Vec<String>)],
    max_width: u16,
) {
    let height = usize::from(area.height);
    // Keep the newest toasts that fit.
    let mut rows = 0;
    let mut first = toasts.len();
    while first > 0 {
        let take = toasts[first - 1].1.len();
        if rows + take > height && rows > 0 {
            break;
        }
        rows += take.min(height);
        first -= 1;
    }
    let mut y = area.bottom();
    for (role, lines) in toasts[first..].iter().rev() {
        let lines = &lines[..lines.len().min(height)];
        let widest = lines
            .iter()
            .map(|l| Span::raw(l.as_str()).width())
            .max()
            .unwrap_or(0);
        let want = u16::try_from(widest + 2).unwrap_or(u16::MAX);
        let width = want.min(max_width).min(area.width);
        for text in lines.iter().rev() {
            if y <= area.y {
                return;
            }
            y -= 1;
            let pad = usize::from(width.saturating_sub(2))
                .saturating_sub(Span::raw(text.as_str()).width());
            let rect = Rect::new(area.right() - width, y, width, 1);
            surface.line(
                rect,
                &Line::from_spans([Span::styled(
                    format!(" {text}{} ", " ".repeat(pad)),
                    role.style().reverse(),
                )]),
            );
        }
    }
}
