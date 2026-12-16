//! Footer: the keys of the focused context, from the keymap labels
//! ([`Keymap::footer`](crate::app::keymap::Keymap::footer)).
//!
//! What fits is shown whole: when the keys are wider than the screen, the
//! last ones are dropped, but `stop`, `help` and an overlay's Escape stay,
//! because the person must always see how to stop, how to leave and where
//! to look for the rest.
//!
//! Owner: bn-2kd.

use crate::app::keymap::FooterKey;
use crate::render_backend::cols::display_cols;
use crate::render_backend::{Line, Rect, Role, Span, Surface};

/// The hints that are never dropped (`move`: the flow table's navigation).
const KEEP: &[&str] = &["stop", "help", "move"];

/// Space between two keys.
const GAP: usize = 2;

fn entry_width(key: &FooterKey) -> usize {
    display_cols(&key.chord) + 1 + display_cols(key.hint)
}

/// The keys that fit in `width` cells, in their order.
#[must_use]
pub fn fit(keys: &[FooterKey], width: usize) -> Vec<&FooterKey> {
    let mut shown: Vec<&FooterKey> = keys.iter().collect();
    let total = |shown: &[&FooterKey]| {
        shown.iter().map(|k| entry_width(k)).sum::<usize>()
            + GAP * shown.len().saturating_sub(1)
            + 1
    };
    while total(&shown) > width {
        let Some(at) = shown
            .iter()
            .rposition(|k| !KEEP.contains(&k.hint) && !k.chord.contains("Esc"))
        else {
            break;
        };
        shown.remove(at);
    }
    shown
}

/// Draws `keys` in `area`.
pub fn draw(surface: &mut Surface<'_, '_>, area: Rect, keys: &[FooterKey]) {
    let mut spans = vec![Span::raw(" ")];
    for (n, key) in fit(keys, usize::from(area.width)).into_iter().enumerate() {
        if n > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::role(key.chord.clone(), Role::Accent));
        spans.push(Span::role(format!(" {}", key.hint), Role::Muted));
    }
    surface.line(area, &Line::from_spans(spans));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(chord: &str, hint: &'static str) -> FooterKey {
        FooterKey {
            chord: chord.to_owned(),
            hint,
            action: "test",
        }
    }

    #[test]
    fn what_does_not_fit_is_dropped_from_the_end_but_stop_and_help_stay() {
        let keys = [
            key("q", "quit"),
            key("Ctrl+x", "stop"),
            key("r", "replay"),
            key("f", "filter"),
            key("?", "help"),
            key("i", "intercept"),
        ];
        assert_eq!(fit(&keys, 200).len(), 6);
        let hints: Vec<_> = fit(&keys, 30).iter().map(|k| k.hint).collect();
        assert_eq!(hints, ["quit", "stop", "help"]);
        let tiny: Vec<_> = fit(&keys, 1).iter().map(|k| k.hint).collect();
        assert_eq!(tiny, ["stop", "help"]);
    }

    /// bn-dok4: under an overlay, the way out stays when the rest is dropped.
    #[test]
    fn an_overlays_escape_stays_when_the_footer_is_narrow() {
        let keys = [
            key("Ctrl+x", "stop"),
            key("Space", "toggle"),
            key("r", "reference"),
            key("Enter", "compare"),
            key("Esc", "cancel"),
        ];
        let hints: Vec<_> = fit(&keys, 40).iter().map(|k| k.hint).collect();
        assert_eq!(hints, ["stop", "toggle", "cancel"]);
    }

    /// bn-y6tby: a chord or hint of wide text takes its columns, so fewer
    /// keys fit, and what is kept still fits.
    #[test]
    fn keys_are_measured_in_columns() {
        let keys = [
            key("Ctrl+x", "stop"),
            key("日本語", "help"),
            key("a", "日本語日本語"),
        ];
        assert_eq!(entry_width(&keys[1]), 6 + 1 + 4);
        assert_eq!(entry_width(&keys[2]), 1 + 1 + 12);
        let shown = fit(&keys, 24);
        let used: usize = shown.iter().map(|k| entry_width(k)).sum::<usize>()
            + GAP * shown.len().saturating_sub(1);
        assert!(used <= 24, "{used} columns for {} keys", shown.len());
    }
}
