//! Simulator tests of clicks, wheel and splitter drag.
//!
//! Two parts. The first drives a small test model that records the kinds of
//! regions the views record (rows, header cells, tabs, two scrolling panes, a
//! split divider), to pin down what `render_backend::hit` documents. The
//! second (bn-dok4) drives the real `App` on a stand-in engine: the Flows,
//! Findings, Leads and Scripts views, both request editors, the palette and
//! the confirm, scope and scan dialogs, each by clicks and the wheel on the
//! cells they draw.
//!
//! Owner: bn-2ws; the real-App part bn-dok4.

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

// ---- the real App (bn-dok4) ---------------------------------------------------------

mod app {
    use serde_json::json;
    use teapot_tui::app::{App, Msg};
    use teapot_tui::overlays::{intercept, request_editor, scan_dialog};
    use teapot_tui::render_backend::{
        Confirm, Event, Key, KeyCode, Mouse, MouseKind, Screen, Simulator,
    };
    use teapot_tui::views::View;

    use super::super::overlay_keys::{HEAD, ORDER, Stage, detail, staged};
    use super::super::support::LARGE;

    fn screen(sim: &mut Simulator<App>) -> Screen {
        sim.screen(LARGE.0, LARGE.1)
    }

    /// Clicks the first cell that shows `needle`, `dx` columns into it.
    fn click_on(sim: &mut Simulator<App>, needle: &str, dx: u16) {
        let (x, y) = screen(sim)
            .find(needle)
            .unwrap_or_else(|| panic!("`{needle}` is not drawn: {}", screen(sim).text()));
        sim.click(x + dx, y);
    }

    fn wheel_on(sim: &mut Simulator<App>, needle: &str, kind: MouseKind) {
        let (x, y) = screen(sim)
            .find(needle)
            .unwrap_or_else(|| panic!("`{needle}` is not drawn: {}", screen(sim).text()));
        sim.event(&Event::Mouse(Mouse::new(kind, x, y)));
    }

    fn top(sim: &Simulator<App>) -> Option<&'static str> {
        sim.model().overlays().top()
    }

    fn opened(view: char) -> (Simulator<App>, Stage) {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.key(Key::char(view));
        sim.event(&Event::Tick);
        (sim, stage)
    }

    #[test]
    fn flows_a_click_selects_a_row_and_the_wheel_moves_the_selection() {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.key(Key::new(KeyCode::Home));
        assert_eq!(sim.model().selected_flow(), Some(1));
        // The second row of the table: the second "/v1/orders" drawn.
        let s = screen(&mut sim);
        let (x, y) = (0..s.height())
            .filter_map(|y| s.row(y).find("/v1/orders").map(|x| (x, y)))
            .nth(1)
            .expect("two rows");
        let x = u16::try_from(s.row(y)[..x].chars().count()).expect("column");
        sim.click(x, y);
        assert_eq!(sim.model().selected_flow(), Some(2));
        sim.event(&Event::Mouse(Mouse::new(MouseKind::ScrollUp, x, y)));
        assert_eq!(sim.model().selected_flow(), Some(1));
    }

    #[test]
    fn findings_a_click_selects_a_finding() {
        let (mut sim, stage) = opened('5');
        assert_eq!(sim.model().shell().view(), View::Findings);
        assert_eq!(sim.model().findings().selected_id(), Some(3));
        click_on(&mut sim, "xss.reflected", 0);
        assert_eq!(sim.model().findings().selected_id(), Some(5));
        assert_eq!(
            stage.calls("findings.show").pop().expect("a read").args["target"],
            "5"
        );
    }

    #[test]
    fn leads_a_click_selects_a_lead() {
        let (mut sim, stage) = opened('6');
        assert_eq!(sim.model().shell().view(), View::Leads);
        click_on(&mut sim, "idor.guess", 0);
        assert_eq!(sim.model().leads().selected_id(), Some(8));
        assert_eq!(
            stage.calls("leads.show").pop().expect("a read").args["target"],
            "8"
        );
    }

    #[test]
    fn scripts_a_click_selects_a_script() {
        let (mut sim, _stage) = opened('2');
        assert_eq!(sim.model().shell().view(), View::Scripts);
        assert_eq!(sim.model().scripts().selected(), 0);
        click_on(&mut sim, "orders", 0);
        assert_eq!(sim.model().scripts().selected(), 1);
        // `t` on a running script shows no trust dialog: the click moved
        // the keys' target too.
        sim.key(Key::char('t'));
        assert_eq!(top(&sim), None);
    }

    /// The request editor: a click puts the cursor where typing goes; the
    /// wheel scrolls the text and leaves the cursor; a key brings it back.
    #[test]
    fn request_editor_a_click_puts_the_cursor_and_the_wheel_scrolls() {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.key(Key::char('e'));
        assert_eq!(top(&sim), Some("editor"));
        // On the `1` of `"qty":1`.
        click_on(&mut sim, "\"qty\":1", 6);
        sim.type_text("X");
        let text = request_editor::open_text().expect("open");
        assert!(text.contains("\"qty\":X1"), "{text}");

        // A long body: the wheel over the text scrolls it.
        let body = (0..60)
            .map(|i| format!("line {i:02}"))
            .collect::<Vec<_>>()
            .join("\n");
        stage.answer("flows.show", detail(1, &body, "{}"));
        sim.key(Key::new(KeyCode::Esc));
        sim.key(Key::char('e'));
        let first = |sim: &mut Simulator<App>| {
            let s = screen(sim);
            let (_, y) = s.find("POST /v1/orders HTTP/1.1").unwrap_or((0, 2));
            (y, s)
        };
        let (y0, s) = first(&mut sim);
        assert!(s.contains("POST /v1/orders HTTP/1.1"), "{}", s.text());
        wheel_on(&mut sim, "Host: shop.example.test", MouseKind::ScrollDown);
        wheel_on(&mut sim, "line 00", MouseKind::ScrollDown);
        // Two notches, three lines each: the head's four lines, the blank
        // line and `line 00` are above the first row.
        let s = screen(&mut sim);
        assert!(!s.contains("POST /v1/orders HTTP/1.1"), "{}", s.text());
        assert!(s.row(y0).contains("line 01"), "{}", s.text());
        assert_eq!(
            request_editor::open_cursor(),
            Some((0, 0)),
            "the cursor stays"
        );
        // A click on a scrolled line puts the cursor there.
        click_on(&mut sim, "line 03", 0);
        sim.type_text("Y");
        assert!(
            request_editor::open_text().is_some_and(|t| t.contains("Yline 03")),
            "{:?}",
            request_editor::open_text()
        );
        // A key after the wheel: the view follows the cursor again.
        wheel_on(&mut sim, "Yline 03", MouseKind::ScrollDown);
        sim.key(Key::new(KeyCode::Up));
        assert!(screen(&mut sim).contains("Yline 03"));
    }

    /// The intercept editor: the same widget, its own region.
    #[test]
    fn intercept_editor_a_click_puts_the_cursor_and_the_wheel_scrolls() {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.key(Key::char('i'));
        sim.key(Key::new(KeyCode::Enter));
        assert_eq!(top(&sim), Some("intercept-edit"));
        let handle = intercept::handle(sim.model());
        assert_eq!(
            handle.editor_text().as_deref(),
            Some(format!("{HEAD}\n\n{ORDER}").as_str())
        );
        click_on(&mut sim, "\"qty\":1", 6);
        sim.type_text("X");
        let text = handle.editor_text().expect("open");
        assert!(text.contains("\"qty\":X1"), "{text}");
        // The wheel scrolls: the text is short, so it stops at the top line
        // that keeps the last line shown; the request line stays.
        wheel_on(&mut sim, "Host: shop.example.test", MouseKind::ScrollDown);
        assert!(screen(&mut sim).contains("POST /v1/orders HTTP/1.1"));
        wheel_on(&mut sim, "Host: shop.example.test", MouseKind::ScrollUp);
        click_on(&mut sim, "Host: shop", 0);
        sim.type_text("Z");
        assert!(
            handle
                .editor_text()
                .is_some_and(|t| t.contains("\nZHost: shop")),
            "{:?}",
            handle.editor_text()
        );
    }

    #[test]
    fn palette_a_click_selects_and_a_second_click_runs() {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.key(Key::ctrl('p'));
        assert_eq!(top(&sim), Some("palette"));
        click_on(&mut sim, "Show the keys that work here", 0);
        assert_eq!(top(&sim), Some("palette"), "one click selects");
        click_on(&mut sim, "Show the keys that work here", 0);
        assert_eq!(
            top(&sim),
            Some("help"),
            "a click on the selected row runs it"
        );
        // The wheel moves the selection without running anything.
        sim.key(Key::new(KeyCode::Esc));
        sim.key(Key::ctrl('p'));
        wheel_on(
            &mut sim,
            "Show the keys that work here",
            MouseKind::ScrollDown,
        );
        assert_eq!(top(&sim), Some("palette"));
    }

    #[test]
    fn confirm_a_click_on_a_button_answers() {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.model_mut()
            .confirm(Confirm::new("Quit", "Leave teapot?", Msg::Quit));
        click_on(&mut sim, "[ No ]", 2);
        assert_eq!(top(&sim), None);
        assert!(sim.is_running());
        sim.model_mut()
            .confirm(Confirm::new("Quit", "Leave teapot?", Msg::Quit));
        click_on(&mut sim, "[ Yes ]", 2);
        assert!(!sim.is_running(), "yes quit");
    }

    #[test]
    fn scope_dialog_a_click_on_add_adds_and_on_cancel_adds_nothing() {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.key(Key::char('S'));
        assert_eq!(top(&sim), Some("scope"));
        click_on(&mut sim, "[ Cancel ]", 2);
        assert_eq!(top(&sim), None);
        assert_eq!(stage.calls("scope.add"), []);
        sim.key(Key::char('S'));
        // The second choice, then Add.
        click_on(&mut sim, "With subdomains", 0);
        click_on(&mut sim, "[ Add ]", 2);
        assert_eq!(top(&sim), None);
        let added = stage.calls("scope.add");
        assert_eq!(added.len(), 1, "{added:?}");
        assert_eq!(added[0].args["subdomains"], json!(true));
    }

    #[test]
    fn scan_dialog_a_click_changes_a_choice_and_presses_a_button() {
        let stage = Stage::default();
        let (mut sim, _feed) = staged(&stage, None);
        sim.key(Key::char('a'));
        assert_eq!(top(&sim), Some(scan_dialog::NAME));
        let estimates = stage.calls("scan.start").len();
        click_on(&mut sim, "m methods:", 0);
        assert_eq!(sim.model().scan_dialog().args()["methods"], json!("all"));
        assert_eq!(
            stage.calls("scan.start").len(),
            estimates + 1,
            "the estimate is read again"
        );
        // The stand-in refuses the estimate: Scan says so and starts nothing.
        click_on(&mut sim, "[ Scan ]", 2);
        assert_eq!(top(&sim), Some(scan_dialog::NAME));
        assert!(screen(&mut sim).contains("the estimate was refused"));
        assert!(
            stage
                .calls("scan.start")
                .iter()
                .all(|c| c.args["dry_run"] == json!(true)),
            "nothing but dry runs"
        );
        click_on(&mut sim, "[ Cancel ]", 2);
        assert_eq!(top(&sim), None);
    }
}
