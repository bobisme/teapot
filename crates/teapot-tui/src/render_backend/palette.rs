//! The command palette widget (`CommandPalette`, `ActionItem`,
//! `PaletteAction`) behind teapot's types.
//!
//! [`Palette`] holds a list of [`PaletteItem`]s and a query; typing narrows
//! and ranks them (fuzzy: exact, prefix, word starts, substring, then
//! scattered letters), Up/Down/PageUp/PageDown/Home/End move the selection,
//! Enter gives [`PaletteChoice::Execute`] with the selected item's id and
//! Escape gives [`PaletteChoice::Dismiss`]. What the ids mean is the owner's
//! business (`overlays::palette` maps them to registry commands and UI
//! actions).
//!
//! Owner: bn-fh0.

use ftui_widgets::Widget as _;
use ftui_widgets::command_palette::{ActionItem, CommandPalette, PaletteAction};

use super::event::{self, Event};
use super::style::Style;
use super::surface::{Rect, Surface};

/// One entry of the palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteItem {
    /// What [`PaletteChoice::Execute`] returns for it.
    pub id: String,
    /// What is shown and searched.
    pub title: String,
    /// A muted note (a command's summary, a key).
    pub description: String,
    /// A short badge in front of the title (`cmd`, `key`).
    pub category: String,
}

/// What a key in the palette decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteChoice {
    /// Enter on the item with this id.
    Execute(String),
    /// Escape.
    Dismiss,
}

/// Most characters a query keeps (a paste is cut there).
pub const MAX_QUERY: usize = 256;

/// An open palette. See the module docs.
#[derive(Debug)]
pub struct Palette {
    inner: CommandPalette,
    title: String,
    rows: usize,
    /// The items as given, in the order the empty query lists them.
    items: Vec<PaletteItem>,
    /// Whether `inner` holds the titles padded to keep that order.
    ordered: bool,
}

/// A character that takes no cell and three bytes.
const PAD: char = '\u{200b}';

/// The titles with [`PAD`] added so their byte lengths strictly increase in
/// the order given. The toolkit ranks an empty query by title length alone
/// (shorter first); this makes the order the caller's (bn-1zi2) without
/// showing anything.
fn padded(items: &[PaletteItem]) -> Vec<String> {
    let mut last = 0usize;
    items
        .iter()
        .map(|i| {
            let mut len = i.title.len();
            let mut title = i.title.clone();
            while len <= last {
                title.push(PAD);
                len += PAD.len_utf8();
            }
            last = len;
            title
        })
        .collect()
}

fn action_of(item: &PaletteItem, title: String) -> ActionItem {
    let mut action = ActionItem::new(item.id.clone(), title);
    if !item.description.is_empty() {
        action = action.with_description(item.description.clone());
    }
    if !item.category.is_empty() {
        action = action.with_category(item.category.clone());
    }
    action
}

impl Palette {
    /// A palette titled `title` over `items`, open, with an empty query and
    /// at most `rows` results shown at a time.
    #[must_use]
    pub fn new(title: &str, items: Vec<PaletteItem>, rows: usize) -> Self {
        // bn-3ahk: the box is placed here and its border is a panel's, so
        // the palette looks like every other overlay.
        let mut inner = CommandPalette::new()
            .with_title(format!(" {title} "))
            .with_max_visible(rows.max(1))
            .with_fill_area(true);
        inner.open();
        let mut palette = Self {
            inner,
            title: title.to_owned(),
            rows: rows.max(1),
            items,
            ordered: false,
        };
        palette.sync();
        palette
    }

    /// Lists the items in the caller's order while the query is empty, and
    /// under their own titles once something is typed.
    fn sync(&mut self) {
        let ordered = self.inner.query().is_empty();
        if ordered == self.ordered && self.inner.action_count() == self.items.len() {
            return;
        }
        self.ordered = ordered;
        let titles = if ordered {
            padded(&self.items)
        } else {
            self.items.iter().map(|i| i.title.clone()).collect()
        };
        self.inner.replace_actions(
            self.items
                .iter()
                .zip(titles)
                .map(|(item, title)| action_of(item, title))
                .collect(),
        );
    }

    /// Gives a key or paste event to the palette. `None` while it stays open.
    pub fn handle(&mut self, event: &Event) -> Option<PaletteChoice> {
        match event {
            Event::Paste(text) => {
                let mut query = self.inner.query().to_owned();
                query.extend(text.chars().filter(|c| !c.is_control()));
                let query: String = query.chars().take(MAX_QUERY).collect();
                self.inner.set_query(query);
                self.sync();
                None
            }
            Event::Key(_) => {
                if self.inner.query().chars().count() >= MAX_QUERY
                    && matches!(event, Event::Key(k) if k.typed().is_some())
                {
                    return None;
                }
                let raw = event::to_ftui(event)?;
                let answer = self.inner.handle_event(&raw);
                self.sync();
                match answer? {
                    PaletteAction::Execute(id) => Some(PaletteChoice::Execute(id)),
                    PaletteAction::Dismiss => Some(PaletteChoice::Dismiss),
                }
            }
            _ => None,
        }
    }

    /// The query typed so far.
    #[must_use]
    pub fn query(&self) -> &str {
        self.inner.query()
    }

    /// Replaces the query.
    pub fn set_query(&mut self, query: &str) {
        self.inner
            .set_query(query.chars().take(MAX_QUERY).collect::<String>());
        self.sync();
    }

    /// How many items the palette holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.action_count()
    }

    /// Whether the palette holds no items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The ids of the items that match the query, best first.
    #[must_use]
    pub fn results(&self) -> Vec<String> {
        self.inner.results().map(|m| m.action.id.clone()).collect()
    }

    /// The id of the selected item.
    #[must_use]
    pub fn selected(&self) -> Option<&str> {
        self.inner.selected_action().map(|a| a.id.as_str())
    }

    /// Draws the palette centred in `area` (a box about three fifths as wide,
    /// a sixth of the way down), with the cursor in the query.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let area = area.intersection(surface.area());
        if area.width < 10 || area.height < 5 {
            return;
        }
        let width = (area.width * 3 / 5).max(30).min(area.width - 2);
        let rows = u16::try_from(self.inner.results().count().min(self.rows)).unwrap_or(u16::MAX);
        let height = rows
            .saturating_add(3)
            .max(5)
            .min(area.height.saturating_sub(2));
        let palette = Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height / 6,
            width,
            height,
        );
        self.inner.render(palette.to_ftui(), surface.frame());
        // The toolkit draws a rounded border of its own: a panel's replaces
        // it, leaving the inside as drawn.
        surface.panel(palette, &self.title, Style::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render_backend::{Key, KeyCode};

    fn item(id: &str, title: &str) -> PaletteItem {
        PaletteItem {
            id: id.into(),
            title: title.into(),
            description: String::new(),
            category: String::new(),
        }
    }

    fn palette() -> Palette {
        Palette::new(
            "Commands",
            vec![
                item("a", "flows list"),
                item("b", "flows show"),
                item("c", "scope add"),
            ],
            8,
        )
    }

    #[test]
    fn an_empty_query_lists_the_items_in_the_order_given_not_by_title_length() {
        let items = ["flows replay the whole thing", "scope", "intercept on", "a"];
        let mut p = Palette::new("Commands", items.iter().map(|t| item(t, t)).collect(), 8);
        assert_eq!(p.results(), items);
        // Typing ranks by the query; clearing it brings the order back.
        for c in "sco".chars() {
            p.handle(&Event::Key(Key::char(c)));
        }
        assert_eq!(p.selected(), Some("scope"));
        for _ in 0..3 {
            p.handle(&Event::Key(Key::new(KeyCode::Backspace)));
        }
        assert_eq!(p.results(), items);
    }

    #[test]
    fn typing_ranks_and_enter_executes_the_selection() {
        let mut p = palette();
        assert_eq!(p.len(), 3);
        assert_eq!(p.results().len(), 3, "an empty query lists everything");
        for c in "scope".chars() {
            assert_eq!(p.handle(&Event::Key(Key::char(c))), None);
        }
        assert_eq!(p.query(), "scope");
        assert_eq!(p.selected(), Some("c"));
        assert_eq!(
            p.handle(&Event::Key(Key::new(KeyCode::Enter))),
            Some(PaletteChoice::Execute("c".into()))
        );
    }

    #[test]
    fn down_moves_escape_dismisses_and_paste_is_cleaned() {
        let mut p = palette();
        p.handle(&Event::Paste("flows\u{1b}[2J".into()));
        assert_eq!(p.query(), "flows[2J");
        p.set_query("flows");
        let first = p.selected().map(str::to_owned);
        p.handle(&Event::Key(Key::new(KeyCode::Down)));
        assert_ne!(p.selected().map(str::to_owned), first);
        assert_eq!(
            p.handle(&Event::Key(Key::new(KeyCode::Esc))),
            Some(PaletteChoice::Dismiss)
        );
    }
}
