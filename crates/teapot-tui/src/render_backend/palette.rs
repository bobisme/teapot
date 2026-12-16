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
//! Mouse (bn-dok4, [`Palette::on_mouse`]): every result row drawn is the
//! region [`ROW`] with its index in the results; a click selects the row and
//! a click on the selected row executes it, the wheel moves the selection.
//! The toolkit keeps its scroll offset private, so the palette follows it:
//! the offset moves exactly as the toolkit's does (it only moves to keep the
//! selection shown, and every reset puts the selection at the top too).
//!
//! Owner: bn-fh0.

use ftui_widgets::Widget as _;
use ftui_widgets::command_palette::{ActionItem, CommandPalette, PaletteAction};

use super::event::{self, Event, Key, KeyCode, Mouse, MouseButton, MouseKind};
use super::hit::Wheel;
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

/// The hit target of a result row; the index is the row's place in the
/// results.
pub const ROW: &str = "palette.row";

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
    /// The first result shown: the toolkit's scroll offset, followed.
    offset: usize,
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
            offset: 0,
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
                self.follow();
                None
            }
            Event::Key(_) => {
                // cap: characters typed, not columns
                if self.inner.query().chars().count() >= MAX_QUERY
                    && matches!(event, Event::Key(k) if k.typed().is_some())
                {
                    return None;
                }
                let raw = event::to_ftui(event)?;
                let answer = self.inner.handle_event(&raw);
                self.sync();
                self.follow();
                match answer? {
                    PaletteAction::Execute(id) => Some(PaletteChoice::Execute(id)),
                    PaletteAction::Dismiss => Some(PaletteChoice::Dismiss),
                }
            }
            _ => None,
        }
    }

    /// Moves the followed offset as the toolkit moved its own: only so far
    /// as to keep the selection shown.
    fn follow(&mut self) {
        let selected = self.inner.selected_index();
        if selected < self.offset {
            self.offset = selected;
        } else if selected >= self.offset + self.rows {
            self.offset = selected + 1 - self.rows;
        }
    }

    /// Moves the selection to result `index` by the toolkit's own keys
    /// (within the rows shown, so the offset stays).
    fn select(&mut self, index: usize) {
        let last = self.inner.result_count().saturating_sub(1);
        let index = index.min(last);
        while self.inner.selected_index() != index {
            let code = if self.inner.selected_index() < index {
                KeyCode::Down
            } else {
                KeyCode::Up
            };
            let before = self.inner.selected_index();
            self.handle(&Event::Key(Key::new(code)));
            if self.inner.selected_index() == before {
                break;
            }
        }
    }

    /// Gives a mouse event to the palette (bn-dok4): a left click on a
    /// result row ([`ROW`]) selects it, a click on the selected row executes
    /// it; the wheel moves the selection by [`Wheel::STEP`]. `None` while the
    /// palette stays open.
    pub fn on_mouse(&mut self, mouse: &Mouse) -> Option<PaletteChoice> {
        if let Some(wheel) = Wheel::of(mouse.kind) {
            let code = match wheel {
                Wheel::Up => KeyCode::Up,
                Wheel::Down => KeyCode::Down,
                Wheel::Left | Wheel::Right => return None,
            };
            for _ in 0..Wheel::STEP {
                self.handle(&Event::Key(Key::new(code)));
            }
            return None;
        }
        if mouse.kind != MouseKind::Down(MouseButton::Left) {
            return None;
        }
        let hit = mouse.hit.filter(|h| h.target == ROW)?;
        if hit.index == self.inner.selected_index() {
            return self.handle(&Event::Key(Key::new(KeyCode::Enter)));
        }
        self.select(hit.index);
        None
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
        self.follow();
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
        // bn-dok4: the result rows, as the toolkit lays them out (under the
        // border and the query line), each a region.
        let shown = self
            .inner
            .result_count()
            .saturating_sub(self.offset)
            .min(usize::from(height.saturating_sub(3)));
        for row in 0..shown {
            let Ok(dy) = u16::try_from(row) else { break };
            surface.record_hit(
                Rect::new(palette.x + 1, palette.y + 2 + dy, palette.width - 2, 1),
                ROW,
                self.offset + row,
            );
        }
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

    /// bn-dok4: the followed offset is the toolkit's, so a click maps to the
    /// row drawn: a click selects, a second click executes, the wheel moves.
    #[test]
    fn the_offset_follows_the_selection_and_a_click_selects_then_executes() {
        use crate::render_backend::surface::Hit;
        let items: Vec<PaletteItem> = (0..20).map(|i| item(&format!("i{i}"), "x")).collect();
        let mut p = Palette::new("Commands", items, 5);
        for _ in 0..7 {
            p.handle(&Event::Key(Key::new(KeyCode::Down)));
        }
        assert_eq!((p.inner.selected_index(), p.offset), (7, 3));
        p.handle(&Event::Key(Key::new(KeyCode::Up)));
        assert_eq!((p.inner.selected_index(), p.offset), (6, 3));
        let click = |index: usize| {
            let mut m = Mouse::new(MouseKind::Down(MouseButton::Left), 3, 3);
            m.hit = Some(Hit {
                target: ROW,
                index,
                rect: Rect::new(1, 3, 10, 1),
            });
            m
        };
        assert_eq!(p.on_mouse(&click(4)), None);
        assert_eq!((p.inner.selected_index(), p.offset), (4, 3));
        let fourth = p.results()[4].clone();
        assert_eq!(p.on_mouse(&click(4)), Some(PaletteChoice::Execute(fourth)));
        let mut p = Palette::new(
            "Commands",
            (0..20).map(|i| item(&format!("i{i}"), "x")).collect(),
            5,
        );
        p.on_mouse(&Mouse::new(MouseKind::ScrollDown, 3, 3));
        assert_eq!(p.inner.selected_index(), 3);
        p.set_query("i1");
        assert_eq!((p.inner.selected_index(), p.offset), (0, 0));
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
