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

use super::cols::display_cols;
use super::style::Role;
use super::surface::{Line, Rect, Span, Surface};

/// The text of each tab when the bar is `width` columns wide.
///
/// Whole titles when they all fit. When they do not, the selected tab keeps
/// its title and every other one is shortened to its number (the key that
/// shows it), so the selected tab is always visible (bn-294t). When even
/// that does not fit, the tabs farthest from the selected one are left out
/// until it does.
fn tab_labels(titles: &[&str], selected: usize, width: usize) -> Vec<(usize, String)> {
    let len = |t: &str| display_cols(t) + 2;
    let total = |labels: &[(usize, String)]| {
        labels.iter().map(|(_, t)| len(t)).sum::<usize>() + labels.len().saturating_sub(1)
    };
    let full: Vec<(usize, String)> = titles
        .iter()
        .enumerate()
        .map(|(i, t)| (i, (*t).to_owned()))
        .collect();
    if total(&full) <= width {
        return full;
    }
    let mut labels: Vec<(usize, String)> = titles
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if i == selected {
                (i, (*t).to_owned())
            } else {
                (i, (i + 1).to_string())
            }
        })
        .collect();
    // Drop from the far end of the side with more tabs left until it fits.
    while total(&labels) > width && labels.len() > 1 {
        let first = labels.first().map_or(0, |(i, _)| *i);
        let last = labels.last().map_or(0, |(i, _)| *i);
        if selected.abs_diff(first) >= selected.abs_diff(last) {
            labels.remove(0);
        } else {
            labels.pop();
        }
    }
    labels
}

/// Draws `titles` as a tabs bar in `area`, `selected` in the accent role.
///
/// Each tab is recorded as a clickable region `target` with the tab's index.
/// A bar too narrow for every title shortens the others (see
/// [`tab_labels`]), so the selected tab is always drawn.
pub fn tabs(
    surface: &mut Surface<'_, '_>,
    area: Rect,
    titles: &[&str],
    selected: usize,
    target: &'static str,
) {
    let labels = tab_labels(titles, selected, usize::from(area.width));
    let mut x = area.x;
    for (n, (index, title)) in labels.iter().enumerate() {
        let text = format!(" {title} ");
        let width = u16::try_from(display_cols(&text)).unwrap_or(u16::MAX);
        let rect = Rect::new(x, area.y, width, 1).intersection(area);
        if rect.is_empty() {
            break;
        }
        let role = if *index == selected {
            Role::Selected
        } else {
            Role::Muted
        };
        surface.line(rect, &Line::from_spans([Span::role(text, role)]));
        surface.record_hit(rect, target, *index);
        x = x.saturating_add(width);
        // A separator between tabs, where there is room.
        if n + 1 < labels.len() && x < area.right() {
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

#[cfg(test)]
mod tab_tests {
    use super::tab_labels;
    use crate::render_backend::cols::display_cols;

    const TITLES: [&str; 7] = [
        "Flows", "Scripts", "Sitemap", "Sessions", "Findings", "Leads", "Jobs",
    ];

    fn shown(selected: usize, width: usize) -> Vec<usize> {
        tab_labels(&TITLES, selected, width)
            .iter()
            .map(|(i, _)| *i)
            .collect()
    }

    #[test]
    fn whole_titles_when_they_fit() {
        let labels = tab_labels(&TITLES, 0, 80);
        assert_eq!(labels.len(), 7);
        assert_eq!(labels[4].1, "Findings");
    }

    #[test]
    fn the_selected_tab_is_always_shown_at_every_width() {
        for width in 1..90 {
            for selected in 0..TITLES.len() {
                assert!(
                    shown(selected, width).contains(&selected),
                    "tab {selected} missing at width {width}"
                );
            }
        }
    }

    #[test]
    fn others_become_their_number_at_forty_columns() {
        let labels = tab_labels(&TITLES, 6, 40);
        assert_eq!(labels.len(), 7);
        assert_eq!(labels[6].1, "Jobs");
        assert_eq!(labels[0].1, "1");
        let used: usize = labels
            .iter()
            .map(|(_, t)| display_cols(t) + 2)
            .sum::<usize>()
            + 6;
        assert!(used <= 40, "{used} columns");
    }

    /// bn-y6tby: a title of wide text is measured in columns.
    #[test]
    fn titles_of_wide_text_fit_by_columns() {
        let titles = ["日本語日本語", "日本語日本語", "Jobs"];
        for width in [10, 20, 30, 40] {
            let labels = tab_labels(&titles, 2, width);
            let used: usize = labels
                .iter()
                .map(|(_, t)| display_cols(t) + 2)
                .sum::<usize>()
                + labels.len().saturating_sub(1);
            assert!(used <= width || labels.len() == 1, "{width}: {labels:?}");
        }
    }
}
