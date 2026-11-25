//! The command palette (`Ctrl-P`): every registry command plus UI actions.
//!
//! The palette lists every command of the registry (the catalog the `:`
//! line parses against, so a command added to the registry appears here with
//! no TUI change) and every UI action of the action table that is built
//! (the keys' actions: help, filter, the log view...). Typing ranks them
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
use crate::app::actions::{self, ActionDef, ActionId, Target};
use crate::app::keymap::Keymap;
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

/// Actions the palette leaves out: itself.
const HIDDEN: &[ActionId] = &["palette.open", crate::overlays::tour::progress::REFRESHED];

/// The palette's entries: every command of `catalog`, then the actions of
/// `keymap`'s table that are built, with their keys (as `keymap` binds them)
/// in the description.
#[must_use]
pub fn items(catalog: &Catalog, keymap: &Keymap) -> Vec<PaletteItem> {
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
    let keys = keymap.help(&every_context(keymap.table()));
    for def in keymap.table() {
        if HIDDEN.contains(&def.id) || matches!(def.target, Target::Pending(_)) {
            continue;
        }
        let chords: Vec<&str> = keys
            .iter()
            .filter(|k| k.action == def.id)
            .map(|k| k.chord.as_str())
            .collect();
        out.push(PaletteItem {
            id: format!("{ACTION}{}", def.id),
            title: def.help.to_owned(),
            description: chords.join(", "),
            category: "key".to_owned(),
        });
    }
    out
}

fn every_context(table: &[ActionDef]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = table
        .iter()
        .flat_map(|d| d.keys.iter().map(|(context, _)| *context))
        .filter(|c| !c.is_empty())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// `Ctrl-P`: opens the palette.
pub fn open(app: &mut App) -> Cmd<Msg> {
    // bn-1904: the built-in commands plus the script commands the engine lists.
    let catalog = app.catalog();
    let mut entries = items(&catalog, app.keymap());
    if !app.tour().enabled() {
        entries.retain(|item| item.id != format!("{ACTION}{}", crate::overlays::tour::OPEN));
    }
    let palette = Palette::new("Commands", entries, ROWS);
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
        match self.palette.handle(event) {
            Some(PaletteChoice::Execute(id)) => self.execute(&id),
            Some(PaletteChoice::Dismiss) => Handled::Close,
            None => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        self.palette.draw(surface, screen);
    }
}
