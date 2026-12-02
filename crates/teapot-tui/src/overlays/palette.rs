//! The command palette (`Ctrl-P`): every registry command plus UI actions.
//!
//! The palette lists every command of the registry (the catalog the `:`
//! line parses against, so a command added to the registry appears here with
//! no TUI change) and user-facing key actions in the current view. Typing ranks them
//! fuzzily; Enter on:
//!
//! - a **command** opens the `:` line with its words typed (`flows list `),
//!   so its arguments can be added before it runs;
//! - an **action** runs it, as its key would.
//!
//! Escape closes the palette.
//!
//! Owner: bn-fh0.

use std::sync::Arc;

use teapot_api::registry::argv::Catalog;

use super::command_line::Request;
use crate::app::actions::{self, ActionId, Target};
use crate::app::{App, Msg};
use crate::render_backend::palette::{Palette, PaletteChoice, PaletteItem};
use crate::render_backend::{Cmd, Event, Handled, Modal, Rect, Surface};

/// The overlay's name and key context.
pub const NAME: &str = actions::PALETTE;

/// Results shown at a time.
pub const ROWS: usize = 12;

/// The id prefix of a registry command's entry.
pub const COMMAND: &str = "cmd:";

/// The id prefix of a UI action's entry.
pub const ACTION: &str = "ui:";

/// The palette's entries for the current view and project.
#[must_use]
pub fn items(catalog: &Catalog, app: &App) -> Vec<PaletteItem> {
    let mut out: Vec<PaletteItem> = catalog
        .public()
        .map(|c| PaletteItem {
            id: format!("{COMMAND}{}", c.name()),
            title: c.spec().words(),
            description: c.spec().summary.to_owned(),
            // bn-1904: a script's `t.command`, listed by the engine.
            category: if c.is_dynamic() { "script" } else { "cmd" }.to_owned(),
        })
        .collect();
    let keymap = app.keymap();
    let keys = keymap.help(&[app.shell().context()]);
    for def in keymap.table() {
        if def.id == "palette.open" || matches!(def.target, Target::Pending(_)) {
            continue;
        }
        let chords: Vec<&str> = keys
            .iter()
            .filter(|k| k.action == def.id)
            .map(|k| k.chord.as_str())
            .collect();
        let tour = def.id == crate::overlays::tour::OPEN || def.id == crate::overlays::tour::READ;
        if (tour && !app.tour().enabled()) || (!tour && chords.is_empty()) {
            continue;
        }
        out.push(PaletteItem {
            id: format!("{ACTION}{}", def.id),
            title: def.help.to_owned(),
            description: chords.join(", "),
            category: "key".to_owned(),
        });
    }
    order(&mut out);
    out
}

/// The command groups an empty query lists first, in this order: the ones a
/// session of testing reaches for most. The rest follow by name.
const GROUPS: [&str; 8] = [
    "flows",
    "scope",
    "intercept",
    "scan",
    "findings",
    "sessions",
    "jobs",
    "script",
];

/// The empty-query order (bn-1zi2), the order the palette lists before
/// anything is typed: first the keys of the current view (in the keymap's
/// order, so the view's own keys lead), then the commands by group
/// ([`GROUPS`], then the other groups by name), each group by name.
fn order(items: &mut [PaletteItem]) {
    let rank = |item: &PaletteItem| {
        if item.category == "key" {
            return (0, 0, String::new());
        }
        let first = item.title.split(' ').next().unwrap_or_default();
        let group = GROUPS
            .iter()
            .position(|g| *g == first)
            .unwrap_or(GROUPS.len());
        (1, group, item.title.clone())
    };
    // Stable: the keys keep the keymap's order.
    items.sort_by_cached_key(rank);
}

/// `Ctrl-P`: opens the palette.
pub fn open(app: &mut App) -> Cmd<Msg> {
    // bn-1904: the built-in commands plus the script commands the engine lists.
    let catalog = app.catalog();
    let palette = Palette::new("Commands", items(&catalog, app), ROWS);
    // The overlay needs the table to map ids back; the keymap is the app's.
    let actions: Vec<ActionId> = app.keymap().table().iter().map(|d| d.id).collect();
    app.open(PaletteOverlay {
        palette,
        catalog,
        actions,
    });
    Cmd::None
}

/// The open palette, on the overlay stack.
struct PaletteOverlay {
    palette: Palette,
    catalog: Arc<Catalog>,
    actions: Vec<ActionId>,
}

impl PaletteOverlay {
    fn execute(&self, id: &str) -> Handled<Msg> {
        if let Some(name) = id.strip_prefix(COMMAND)
            && let Some(info) = self.catalog.get(name)
        {
            let text = format!("{} ", info.spec().words());
            return Handled::CloseWith(Msg::Line(Request::Open(text)));
        }
        if let Some(id) = id.strip_prefix(ACTION)
            && let Some(action) = self.actions.iter().find(|a| **a == id)
        {
            return Handled::CloseWith(Msg::Action(action));
        }
        Handled::Close
    }
}

impl Modal<Msg> for PaletteOverlay {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        // bn-dok4: a click selects a result, a click on the selected one
        // runs it; the wheel moves the selection.
        let choice = match event {
            Event::Mouse(mouse) => self.palette.on_mouse(mouse),
            _ => self.palette.handle(event),
        };
        match choice {
            Some(PaletteChoice::Execute(id)) => self.execute(&id),
            Some(PaletteChoice::Dismiss) => Handled::Close,
            None => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        self.palette.draw(surface, screen);
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Up/Down".to_owned(), "select"),
            ("Enter".to_owned(), "run"),
            ("Esc".to_owned(), "close"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, title: &str, category: &str) -> PaletteItem {
        PaletteItem {
            id: id.to_owned(),
            title: title.to_owned(),
            description: String::new(),
            category: category.to_owned(),
        }
    }

    /// The empty-query order is deliberate: keys first in the order given,
    /// then command groups in `GROUPS` order, then other groups by name; each
    /// group by name, not by how long a title is.
    #[test]
    fn the_empty_query_lists_keys_then_command_groups_not_by_title_length() {
        let mut items = vec![
            item("c:zz", "zebra list", "cmd"),
            item("c:scope", "scope list", "cmd"),
            item("k:long", "A long help text for a key", "key"),
            item("c:flows-show", "flows show", "cmd"),
            item("k:a", "Quit", "key"),
            item("c:flows-list", "flows list", "cmd"),
            item("c:intercept", "intercept on", "cmd"),
            item("c:alpha", "alpha run", "cmd"),
        ];
        order(&mut items);
        let ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "k:long",
                "k:a",
                "c:flows-list",
                "c:flows-show",
                "c:scope",
                "c:intercept",
                "c:alpha",
                "c:zz"
            ]
        );
        // And the palette shows exactly that order.
        let p = Palette::new("Commands", items, ROWS);
        assert_eq!(p.results().first().map(String::as_str), Some("k:long"));
        assert_eq!(p.results().get(2).map(String::as_str), Some("c:flows-list"));
    }
}
