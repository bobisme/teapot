//! Simulator tests of the grid adapter: 1,000 rows by 8 columns scroll
//! without being built, a click selects a cell, a narrow terminal scrolls
//! columns, surprising cells read without colour, hostile text stays in its
//! box, and a size too small for one cell neither panics nor loops. Owner:
//! bn-1tuw (M4, notes/m4-layout.md).

use std::borrow::Cow;

use teapot_tui::render_backend::grid::{
    Grid, GridCell, GridColumn, GridPos, GridSpec, SURPRISE_MARK,
};
use teapot_tui::render_backend::{
    Attrs, Cmd, Event, Key, KeyCode, Model, Mouse, MouseKind, Role, Screen, Simulator, Surface,
};

use super::support::{LARGE, SMALL, assert_snapshot};

/// A demo state: a grid of `rows` by the columns, in a simulator.
struct Demo {
    grid: Grid,
    columns: Vec<GridColumn<'static>>,
    rows: usize,
    /// What the cell `(r, c)` says; a test overrides it.
    text: fn(usize, usize) -> String,
    /// A cell that is surprising.
    surprising: Option<(usize, usize)>,
}

enum Msg {
    Event(Event),
}

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        Self::Event(e)
    }
}

fn plain(r: usize, c: usize) -> String {
    format!("r{r}c{c}")
}

impl Demo {
    fn new(rows: usize, columns: usize) -> Self {
        Self {
            grid: Grid::new("grid.pane", "grid.cell"),
            columns: (0..columns)
                .map(|c| GridColumn::new(format!("sess{c}"), 8))
                .collect(),
            rows,
            text: plain,
            surprising: None,
        }
    }
}

impl Model for Demo {
    type Msg = Msg;

    fn update(&mut self, Msg::Event(event): Msg) -> Cmd<Msg> {
        match event {
            Event::Key(k) => {
                self.grid.on_key(&k, self.rows, self.columns.len());
            }
            Event::Mouse(m) => {
                self.grid.on_mouse(&m, self.rows, self.columns.len());
            }
            _ => {}
        }
        Cmd::None
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        let area = surface.area();
        let spec = GridSpec {
            corner: "endpoint",
            row_header_width: 12,
            columns: &self.columns,
            rows: self.rows,
        };
        self.grid.draw(
            surface,
            area,
            &spec,
            |r| Cow::Owned(format!("GET /api/{r}")),
            |r, c| {
                let cell = GridCell::new((self.text)(r, c), Role::Text);
                if self.surprising == Some((r, c)) {
                    cell.surprising()
                } else {
                    cell
                }
            },
        );
    }
}

const fn key(code: KeyCode) -> Key {
    Key::new(code)
}

#[test]
fn a_thousand_rows_are_not_built() {
    let mut sim = Simulator::new(Demo::new(1000, 8));
    let screen = sim.screen(SMALL.0, SMALL.1);
    let g = &sim.model().grid;
    assert_eq!(g.built_rows(), usize::from(SMALL.1) - 1);
    assert!(g.built_cells() <= g.built_rows() * 8);
    assert!(screen.contains("GET /api/0"));
    // Scrolling by a page, then to the end, still builds one screenful.
    sim.key(key(KeyCode::PageDown));
    sim.screen(SMALL.0, SMALL.1);
    assert!(sim.model().grid.built_rows() < usize::from(SMALL.1));
    assert!(sim.model().grid.row_offset() > 0);
    sim.key(key(KeyCode::End));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert_eq!(sim.model().grid.selected().row, 999);
    assert!(screen.contains("GET /api/999"));
    assert!(!screen.contains("GET /api/0 "));
    assert!(sim.model().grid.built_rows() < usize::from(SMALL.1));
    // The header row stays while the rows scroll.
    assert!(screen.row(0).contains("endpoint"));
    assert!(screen.row(0).contains("sess0"));
}

#[test]
fn a_growing_grid_of_100000_rows_asks_only_for_visible_cells() {
    let asked = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    let columns: Vec<GridColumn<'static>> = (0..8)
        .map(|c| GridColumn::new(format!("c{c}"), 8))
        .collect();
    let mut sim = Simulator::new(Fixed {
        grid: Grid::new("grid.pane", "grid.cell"),
        columns,
        rows: 100_000,
        asked: asked.clone(),
    });
    for step in 0..3 {
        // Appending rows only raises the count.
        let rows = 100_000 + step * 1000;
        let fixed = sim.model_mut();
        fixed.rows = rows;
        fixed.grid.select(GridPos {
            row: rows - 1,
            col: 0,
        });
        asked.set(0);
        let screen = sim.screen(SMALL.0, SMALL.1);
        assert!(screen.contains(&format!("r{}", rows - 1)));
        let visible = (usize::from(SMALL.1) - 1) * 8;
        assert!(asked.get() <= visible, "asked {}", asked.get());
        assert_eq!(sim.model().grid.built_cells(), asked.get());
    }
}

/// A grid whose cell callback counts its calls.
struct Fixed {
    grid: Grid,
    columns: Vec<GridColumn<'static>>,
    rows: usize,
    asked: std::rc::Rc<std::cell::Cell<usize>>,
}

impl Model for Fixed {
    type Msg = Msg;

    fn update(&mut self, _: Msg) -> Cmd<Msg> {
        Cmd::None
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        let area = surface.area();
        let spec = GridSpec {
            corner: "",
            row_header_width: 8,
            columns: &self.columns,
            rows: self.rows,
        };
        self.grid.draw(
            surface,
            area,
            &spec,
            |r| Cow::Owned(format!("r{r}")),
            |_, _| {
                self.asked.set(self.asked.get() + 1);
                GridCell::new("x", Role::Text)
            },
        );
    }
}

#[test]
fn a_click_selects_a_cell() {
    let mut sim = Simulator::new(Demo::new(1000, 8));
    let screen = sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find("r3c2").expect("the cell is on screen");
    sim.click(x, y);
    assert_eq!(sim.model().grid.selected(), GridPos { row: 3, col: 2 });
    let screen = sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find("r3c2").expect("still there");
    assert!(
        screen
            .style_at(x, y)
            .expect("styled")
            .attrs
            .contains(Attrs::REVERSE)
    );
    // The neighbour is not reversed.
    let (nx, ny) = screen.find("r3c1").expect("neighbour");
    assert!(
        !screen
            .style_at(nx, ny)
            .expect("styled")
            .attrs
            .contains(Attrs::REVERSE)
    );
    // A click on a header selects nothing new.
    sim.click(0, 0);
    assert_eq!(sim.model().grid.selected(), GridPos { row: 3, col: 2 });
}

#[test]
fn arrows_move_the_cell_and_the_wheel_scrolls() {
    let mut sim = Simulator::new(Demo::new(1000, 8));
    sim.screen(SMALL.0, SMALL.1);
    sim.keys(&[key(KeyCode::Down), key(KeyCode::Right), Key::char('j')]);
    assert_eq!(sim.model().grid.selected(), GridPos { row: 2, col: 1 });
    sim.keys(&[Key::char('g'), Key::char('g')]);
    assert_eq!(sim.model().grid.selected().row, 0);
    sim.event(&Event::Mouse(Mouse::new(MouseKind::ScrollDown, 30, 5)));
    assert_eq!(sim.model().grid.selected().row, 3);
}

#[test]
fn a_narrow_terminal_scrolls_columns_under_the_frozen_first_column() {
    // 12 (row headers) + 1 + 3 columns of 8 and gaps = 12 + 1 + 26 = 39.
    let mut sim = Simulator::new(Demo::new(20, 8));
    let screen = sim.screen(40, 10);
    assert!(screen.contains("sess2"));
    assert!(!screen.contains("sess5"));
    for _ in 0..6 {
        sim.key(key(KeyCode::Right));
    }
    let screen = sim.screen(40, 10);
    assert_eq!(sim.model().grid.selected().col, 6);
    assert!(sim.model().grid.col_offset() > 0);
    // The selected column is whole and in view; the first column is frozen.
    assert!(screen.contains("sess6"));
    assert!(screen.contains("r0c6"));
    assert!(!screen.contains("sess0"));
    assert!(screen.row(1).starts_with("GET /api/0"));
    assert!(screen.row(0).starts_with("endpoint"));
    // Nothing is drawn past the area.
    for y in 0..screen.height() {
        assert!(screen.row(y).chars().count() <= 40);
    }
    for _ in 0..6 {
        sim.key(Key::char('h'));
    }
    let screen = sim.screen(40, 10);
    assert!(screen.contains("sess0"));
}

#[test]
fn a_surprising_cell_reads_without_colour() {
    let mut demo = Demo::new(5, 3);
    demo.surprising = Some((1, 1));
    let mut sim = Simulator::new(demo);
    let screen = sim.screen(60, 8);
    let (x, y) = screen.find("r1c1").expect("cell");
    // The mark sits right before the text, and the style is the warning
    // role's (bold as well as yellow).
    assert_eq!(
        screen.row(y).chars().nth(usize::from(x) - 1),
        Some(SURPRISE_MARK)
    );
    let style = screen.style_at(x, y).expect("styled");
    assert_eq!(style.fg, Role::Warning.style().fg);
    assert!(style.attrs.contains(Attrs::BOLD));
    // No other cell has the mark.
    assert_eq!(screen.text().matches(SURPRISE_MARK).count(), 1);
}

#[test]
fn hostile_text_stays_escaped_and_in_its_box() {
    let mut demo = Demo::new(3, 3);
    demo.text = |r, c| match (r, c) {
        (0, 0) => "\u{1b}[31mred\u{1b}[0m".to_owned(),
        (0, 1) => "\u{202e}evil".to_owned(),
        (0, 2) => "x".repeat(100_000),
        (1, 0) => "日本語日本語日本語".to_owned(),
        (1, 1) => "\u{301}\u{301}e\u{301}".to_owned(),
        (1, 2) => "a\nb\rc\td".to_owned(),
        _ => plain(r, c),
    };
    for column in &mut demo.columns {
        column.width = 16;
    }
    let mut sim = Simulator::new(demo);
    let screen = sim.screen(60, 8);
    let all = screen.text();
    assert!(!all.contains('\u{1b}'));
    assert!(!all.contains('\u{202e}'));
    // Three data rows under the header: no cell broke a line.
    assert!(
        all.lines().skip(4).all(|l| l.trim().is_empty()),
        "no cell broke a line:\n{all}"
    );
    assert!(screen.contains("\\x1b[31mred"));
    assert!(screen.contains("\\u{202e}evil"));
    assert!(screen.contains('…'.to_string().as_str()));
    // Row 0 of data is screen row 1: the long cell is cut at its box and
    // the line is no wider than the screen.
    for y in 0..screen.height() {
        assert!(screen.row(y).chars().count() <= 60);
    }
    // The cell after the wide-text cell starts in its own column.
    assert!(screen.row(2).contains("日本語日本語…") || screen.row(2).contains("日本語"));
    // Control characters in a cell become a space or an escape, never a break.
    assert!(screen.contains("a\\x0ab\\x0dc d"));
}

#[test]
fn a_size_too_small_for_a_cell_does_not_panic_or_loop() {
    for (w, h) in [
        (0, 0),
        (1, 1),
        (1, 5),
        (5, 1),
        (2, 2),
        (3, 3),
        (13, 2),
        (14, 2),
        (20, 1),
    ] {
        let mut demo = Demo::new(1000, 8);
        demo.surprising = Some((0, 0));
        let mut sim = Simulator::new(demo);
        sim.key(key(KeyCode::End));
        sim.key(key(KeyCode::Right));
        let screen = sim.screen(w, h);
        // The simulator draws at least one cell.
        assert_eq!(screen.width(), w.max(1));
        assert_eq!(screen.height(), h.max(1));
        sim.click(0, 0);
        sim.click(w.saturating_sub(1), h.saturating_sub(1));
    }
    // An empty grid draws its headers and nothing else.
    let mut sim = Simulator::new(Demo::new(0, 0));
    let screen = sim.screen(40, 5);
    assert!(screen.contains("endpoint"));
    assert_eq!(sim.model().grid.built_rows(), 0);
}

#[test]
fn snapshot_small() {
    let mut demo = Demo::new(1000, 8);
    demo.surprising = Some((2, 3));
    let mut sim = Simulator::new(demo);
    sim.keys(&[key(KeyCode::Down), key(KeyCode::Right)]);
    assert_snapshot("grid_small", &sim.screen(SMALL.0, SMALL.1));
}

#[test]
fn snapshot_large() {
    let mut demo = Demo::new(1000, 8);
    demo.surprising = Some((2, 3));
    let mut sim = Simulator::new(demo);
    sim.keys(&[key(KeyCode::PageDown), key(KeyCode::Right)]);
    let screen: Screen = sim.screen(LARGE.0, LARGE.1);
    assert_snapshot("grid_large", &screen);
}
