//! Simulator tests of clicks, wheel and splitter drag.
//!
//! The views the bones build later (flow table, tabs) are not here yet, so
//! the test view below records the same kinds of regions they will (rows,
//! header cells, tabs, two scrolling panes, a split divider) and reacts the
//! way `render_backend::hit` documents.
//!
//! Owner: bn-2ws.

use teapot_tui::render_backend::hit::{DividerDrag, Wheel, wheel_over, wheel_over_any};
use teapot_tui::render_backend::{
    Cmd, Constraint, Direction, Event, Line, Model, Mouse, MouseButton, MouseKind, Rect, Role,
    Simulator, Span, Split, Surface, layout,
};

const TAB: &str = "t.tab";
const HEADER: &str = "t.header";
const ROW: &str = "t.row";
const LEFT: &str = "t.left";
const RIGHT: &str = "t.right";
const DIVIDER: &str = "t.divider";

const TABS: [&str; 3] = ["Flows", "Scope", "Log"];
const COLUMNS: [&str; 3] = ["Host", "Status", "Size"];

/// Tabs on row 0, header on row 1, then a split: rows on the left, a long
/// text on the right.
struct Test {
    tab: usize,
    sorted_by: Option<usize>,
    selected: usize,
    left_scroll: usize,
    right_scroll: usize,
    focus_left: bool,
    split: Split,
    drag: DividerDrag,
    body: Rect,
}

enum Msg {
    Event(Event),
}

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        Self::Event(e)
    }
}

impl Test {
    fn new() -> Self {
        Self {
            tab: 0,
            sorted_by: None,
            selected: 0,
            left_scroll: 0,
            right_scroll: 0,
            focus_left: true,
            split: Split::new(Direction::Horizontal, 50),
            drag: DividerDrag::default(),
            body: Rect::new(0, 2, 60, 10),
        }
    }

    fn mouse(&mut self, m: &Mouse) {
        if self.drag.handle(m, DIVIDER, &mut self.split, self.body) {
            return;
        }
        if let Some(w) = wheel_over_any(m, &[LEFT, ROW]) {
            self.left_scroll = w.apply_rows(self.left_scroll, 40);
            return;
        }
        if let Some(w) = wheel_over(m, RIGHT) {
            self.right_scroll = w.apply_rows(self.right_scroll, 40);
            return;
        }
        if m.kind != MouseKind::Down(MouseButton::Left) {
            return;
        }
        match m.hit {
            Some(h) if h.target == TAB => self.tab = h.index,
            Some(h) if h.target == HEADER => self.sorted_by = Some(h.index),
            Some(h) if h.target == ROW => self.selected = h.index + self.left_scroll,
            _ => {}
        }
    }
}

impl Model for Test {
    type Msg = Msg;

    fn update(&mut self, Msg::Event(e): Msg) -> Cmd<Msg> {
        if let Event::Mouse(m) = &e {
            self.mouse(m);
        }
        Cmd::None
    }

    fn view(&self, s: &mut Surface<'_, '_>) {
        let area = s.area();
        let [tabs, header, body] = layout::rows(
            area,
            &[Constraint::Fixed(1), Constraint::Fixed(1), Constraint::Fill],
        )[..] else {
            return;
        };
        let mut x = 0;
        for (i, t) in TABS.iter().enumerate() {
            let role = if i == self.tab {
                Role::Selected
            } else {
                Role::Text
            };
            let w = u16::try_from(t.len() + 2).unwrap_or(0);
            s.print(x, tabs.y, &format!(" {t} "), role.style());
            s.record_hit(Rect::new(x, tabs.y, w, 1), TAB, i);
            x += w;
        }
        let mut x = 0;
        for (i, c) in COLUMNS.iter().enumerate() {
            let mark = if self.sorted_by == Some(i) { "v" } else { " " };
            s.print(x, header.y, &format!("{c}{mark}"), Role::Header.style());
            s.record_hit(Rect::new(x, header.y, 10, 1), HEADER, i);
            x += 10;
        }
        let areas = self.split.areas(body);
        // The pane first, its rows after: the last region recorded is topmost.
        s.record_hit(areas.first, LEFT, 0);
        for r in 0..areas.first.height {
            let row = areas.first.row(r);
            let n = usize::from(r) + self.left_scroll;
            let role = if n == self.selected {
                Role::Selected
            } else {
                Role::Text
            };
            s.line(
                row,
                &Line::from_spans([Span::role(format!("row{n}"), role)]),
            );
            s.record_hit(row, ROW, usize::from(r));
        }
        for r in 0..areas.second.height {
            let n = usize::from(r) + self.right_scroll;
            s.line(
                areas.second.row(r),
                &Line::from_spans([Span::role(format!("note{n}"), Role::Text)]),
            );
        }
        s.record_hit(areas.second, RIGHT, 0);
        s.record_hit(areas.divider, DIVIDER, 0);
    }
}

fn sim() -> Simulator<Test> {
    Simulator::new(Test::new())
}

fn wheel(sim: &mut Simulator<Test>, kind: MouseKind, x: u16, y: u16) {
    sim.event(&Event::Mouse(Mouse::new(kind, x, y)));
}

#[test]
fn a_click_on_a_list_row_selects_it() {
    let mut sim = sim();
    let screen = sim.screen(60, 14);
    let (x, y) = screen.find("row3").expect("row3 drawn");
    sim.click(x, y);
    assert_eq!(sim.model().selected, 3);
    assert!(
        sim.screen(60, 14)
            .style_at(x, y)
            .expect("cell drawn")
            .attrs
            .contains(teapot_tui::render_backend::Attrs::REVERSE)
    );
}

#[test]
fn a_click_on_a_header_cell_sorts_by_it() {
    let mut sim = sim();
    let screen = sim.screen(60, 14);
    let (x, y) = screen.find("Status").expect("header drawn");
    sim.click(x, y);
    assert_eq!(sim.model().sorted_by, Some(1));
    assert!(sim.screen(60, 14).contains("Statusv"));
}

#[test]
fn a_click_on_a_tab_switches_to_it() {
    let mut sim = sim();
    let screen = sim.screen(60, 14);
    let (x, y) = screen.find("Log").expect("tab drawn");
    sim.click(x, y);
    assert_eq!(sim.model().tab, 2);
}

#[test]
fn a_click_on_nothing_changes_nothing() {
    let mut sim = sim();
    sim.screen(60, 14);
    sim.click(59, 13);
    let m = sim.model();
    assert_eq!((m.tab, m.selected, m.sorted_by), (0, 0, None));
}

#[test]
fn the_wheel_scrolls_the_pane_under_the_pointer_not_the_focused_one() {
    let mut sim = sim();
    sim.screen(60, 14);
    assert!(sim.model().focus_left, "the left pane has focus");
    // The right pane starts after the divider at column 30.
    wheel(&mut sim, MouseKind::ScrollDown, 45, 5);
    assert_eq!((sim.model().left_scroll, sim.model().right_scroll), (0, 3));
    wheel(&mut sim, MouseKind::ScrollDown, 5, 5);
    wheel(&mut sim, MouseKind::ScrollDown, 5, 5);
    assert_eq!((sim.model().left_scroll, sim.model().right_scroll), (6, 3));
    wheel(&mut sim, MouseKind::ScrollUp, 45, 5);
    assert_eq!(sim.model().right_scroll, 0);
    // Over neither pane (the tab row): nothing scrolls.
    wheel(&mut sim, MouseKind::ScrollDown, 5, 0);
    assert_eq!((sim.model().left_scroll, sim.model().right_scroll), (6, 0));
    assert!(sim.screen(60, 14).contains("note0"));
    assert_eq!(Wheel::Down.rows(), 3);
}

#[test]
fn dragging_the_divider_changes_the_ratio_and_the_layout() {
    let mut sim = sim();
    let screen = sim.screen(60, 14);
    let before = sim.model().split.permille();
    let divider = sim.model().split.areas(sim.model().body).divider;
    assert!(screen.contains("note0"));
    sim.event(&Event::Mouse(Mouse::new(
        MouseKind::Down(MouseButton::Left),
        divider.x,
        5,
    )));
    sim.event(&Event::Mouse(Mouse::new(
        MouseKind::Drag(MouseButton::Left),
        20,
        5,
    )));
    // The pointer leaves the divider's one cell; the drag keeps going.
    sim.event(&Event::Mouse(Mouse::new(
        MouseKind::Drag(MouseButton::Left),
        42,
        9,
    )));
    sim.event(&Event::Mouse(Mouse::new(
        MouseKind::Up(MouseButton::Left),
        42,
        9,
    )));
    let after = sim.model().split.permille();
    assert!(after > before, "{before} -> {after}");
    assert_eq!(sim.model().split.areas(sim.model().body).divider.x, 42);
    // The next frame lays the panes out at the new ratio, and a later move
    // with no button down does not drag.
    let screen = sim.screen(60, 14);
    let (x, _) = screen.find("note0").expect("right pane drawn");
    assert_eq!(x, 43);
    wheel(&mut sim, MouseKind::Moved, 10, 5);
    assert_eq!(sim.model().split.permille(), after);
}
