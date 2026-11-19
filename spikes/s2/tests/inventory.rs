//! Plan section 10.2, checked BY USE against ftui 0.7.0.
//!
//! Each test exercises one item the plan says frankentui provides: it builds
//! the thing through its public 0.7.0 API, renders it headless (or drives it),
//! and asserts on what came out. A test that compiles and passes is the
//! evidence for the corrected inventory table in RESULTS.md; notes in each
//! test record what differs from the plan's wording.

use std::sync::Arc;
use std::time::Instant;

use ftui_core::event::{Event, KeyCode, KeyEvent, Modifiers};
use ftui_core::geometry::Rect;
use ftui_core::keybinding::{Chord, Dispatch, KeyDispatcher, KeyMap};
use ftui_render::buffer::Buffer;
use ftui_render::frame::{Frame, HitId, HitRegion};
use ftui_render::grapheme_pool::GraphemePool;
use ftui_style::Style;
use ftui_widgets::{StatefulWidget, Widget};

fn rows(buf: &Buffer) -> Vec<String> {
    (0..buf.height())
        .map(|y| {
            (0..buf.width())
                .map(|x| buf.get(x, y).and_then(|c| c.content.as_char()).unwrap_or(' '))
                .collect::<String>()
        })
        .collect()
}

fn render(w: u16, h: u16, f: impl FnOnce(&mut Frame)) -> Vec<String> {
    let mut pool = GraphemePool::new();
    let mut frame = Frame::new(w, h, &mut pool);
    f(&mut frame);
    rows(&frame.buffer)
}

fn screen_has(rows: &[String], needle: &str) -> bool {
    rows.iter().any(|r| r.contains(needle))
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c))
}

// ---------------------------------------------------------------- list/table

#[test]
fn virtualized_list_renders_only_the_window_of_a_large_slice() {
    use ftui_widgets::{VirtualizedList, VirtualizedListState};
    // 0.7.0: `VirtualizedList::new(&[T])` takes a materialised slice, T: RenderItem.
    // There is no "length + fetch row i" form on the widget (the `Virtualized<T>`
    // container has an `External{len}` storage, but the widget does not use it).
    let items: Vec<String> = (0..100_000).map(|i| format!("row {i}")).collect();
    let mut st = VirtualizedListState::new();
    st.select(Some(99_999));
    let out = render(30, 10, |f| {
        VirtualizedList::new(&items).fixed_height(1).render(Rect::new(0, 0, 30, 10), f, &mut st)
    });
    assert!(screen_has(&out, "row 99999"), "{out:#?}");
    assert!(!screen_has(&out, "row 0 "));
    // Follow mode exists on the state.
    let st2 = VirtualizedListState::new().with_follow(true);
    assert!(st2.follow_mode());
}

#[test]
fn table_exists_and_takes_materialised_rows() {
    use ftui_layout::Constraint;
    use ftui_widgets::table::{Row, Table, TableState};
    // Plan: "the built-in Table materialises every row and sorts cell text".
    // 0.7.0: `Table::new(rows: IntoIterator<Item = Row>, widths)` - every row is
    // built up front; TableState has set_sort/set_filter on cell text.
    let rows_v: Vec<Row> = (0..50).map(|i| Row::new([format!("{i}"), "GET".into()])).collect();
    let mut st = TableState::default();
    st.set_sort(Some(0), true);
    let out = render(30, 6, |f| {
        let t = Table::new(rows_v, [Constraint::Fixed(5), Constraint::Fixed(6)])
            .header(Row::new(["id", "meth"]));
        StatefulWidget::render(&t, Rect::new(0, 0, 30, 6), f, &mut st)
    });
    assert!(screen_has(&out, "meth"), "{out:#?}");
}

#[test]
fn tree_renders_with_guides() {
    use ftui_widgets::tree::{Tree, TreeNode};
    let root = TreeNode::new("example.com")
        .child(TreeNode::new("api").child(TreeNode::new("orders")))
        .child(TreeNode::new("static"))
        .with_expanded(true);
    let out = render(30, 6, |f| Tree::new(root).render(Rect::new(0, 0, 30, 6), f));
    assert!(screen_has(&out, "example.com"), "{out:#?}");
    assert!(screen_has(&out, "api"));
}

// ---------------------------------------------------------------- tabs, input, text

#[test]
fn tabs_bar_with_state_and_keys() {
    use ftui_widgets::{Tab, Tabs, TabsState};
    let mut st = TabsState::default();
    assert!(st.next(3));
    let out = render(40, 1, |f| {
        let t = Tabs::new(["Flows", "Leads", "Jobs"].map(Tab::new));
        StatefulWidget::render(&t, Rect::new(0, 0, 40, 1), f, &mut st)
    });
    assert!(screen_has(&out, "Flows") && screen_has(&out, "Jobs"), "{out:#?}");
}

#[test]
fn text_input_with_history() {
    use ftui_widgets::input::TextInput;
    let mut ti = TextInput::new().with_history(10).with_focused(true);
    for c in "host:api".chars() {
        ti.handle_event(&key(KeyCode::Char(c)));
    }
    assert_eq!(ti.value(), "host:api");
    ti.push_history();
    ti.clear();
    // Up recalls history in the widget itself.
    ti.handle_event(&key(KeyCode::Up));
    assert_eq!(ti.value(), "host:api");
    let out = render(20, 1, |f| ti.render(Rect::new(0, 0, 20, 1), f));
    assert!(screen_has(&out, "host:api"));
}

#[test]
fn text_area_rope_undo_and_line_highlighter_hook() {
    use ftui_widgets::textarea::{LineHighlighter, TextArea};
    let hl: LineHighlighter = Arc::new(|_line, text: &str| {
        text.find("Host").map(|i| (i..i + 4, Style::new().bold())).into_iter().collect()
    });
    let mut ta = TextArea::new()
        .with_text("GET / HTTP/1.1\nHost: a")
        .with_highlighter(hl)
        .with_soft_wrap(true);
    assert_eq!(ta.line_count(), 2);
    ta.insert_text("X");
    assert!(ta.text().contains('X'));
    ta.undo();
    assert!(!ta.text().contains('X'));
    // The editor underneath is ftui_text's rope editor.
    let _ed: &ftui_text::editor::Editor = ta.editor();
    let out = render(30, 3, |f| Widget::render(&ta, Rect::new(0, 0, 30, 3), f));
    assert!(screen_has(&out, "Host: a"), "{out:#?}");
}

#[test]
fn scrollable_wrapped_text_via_paragraph() {
    use ftui_text::WrapMode;
    use ftui_widgets::paragraph::Paragraph;
    let long = "word ".repeat(40);
    let out = render(20, 5, |f| {
        Paragraph::new(long.as_str())
            .wrap(WrapMode::Word)
            .scroll((1, 0))
            .render(Rect::new(0, 0, 20, 5), f)
    });
    assert!(out.iter().filter(|r| r.contains("word")).count() >= 4, "{out:#?}");
}

#[test]
fn styled_spans_and_syntax_tokenizers_json_html_js_css() {
    use ftui_extras::syntax::SyntaxHighlighter;
    // Lives in ftui-extras behind the `syntax` feature, not in ftui-widgets.
    let h = SyntaxHighlighter::new();
    for lang in ["json", "html", "js", "css"] {
        assert!(h.supports_language(lang), "missing tokenizer for {lang}");
    }
    // No HTTP or XML tokenizer (plan already says we build those).
    assert!(!h.supports_language("http"));
    let text = h.highlight("{\"a\": 1}", "json");
    let spans: usize = text.lines().iter().map(|l| l.spans().len()).sum();
    assert!(spans > 1, "expected multiple styled spans");
}

#[test]
fn json_view_folds_and_renders() {
    use ftui_widgets::json_view::{JsonView, JsonViewState};
    let v = JsonView::new(r#"{"items":[{"id":7,"qty":-1}],"ok":true}"#);
    let mut st = JsonViewState::new();
    st.fold_all(&v);
    let out = render(40, 8, |f| StatefulWidget::render(&v, Rect::new(0, 0, 40, 8), f, &mut st));
    assert!(screen_has(&out, "items") || screen_has(&out, "{"), "{out:#?}");
}

// ---------------------------------------------------------------- overlays

#[test]
fn command_palette_ranks_and_executes() {
    use ftui_widgets::command_palette::{ActionItem, CommandPalette, PaletteAction};
    let mut p = CommandPalette::new();
    p.register_action(ActionItem::new("replay", "Replay flow"));
    p.register_action(ActionItem::new("scan", "Scan selection"));
    p.open();
    for c in "repl".chars() {
        let _ = p.handle_event(&key(KeyCode::Char(c)));
    }
    assert_eq!(p.selected_action().map(|a| a.id.as_str()), Some("replay"));
    let out = render(60, 12, |f| p.render(Rect::new(0, 0, 60, 12), f));
    assert!(screen_has(&out, "Replay flow"), "{out:#?}");
    assert_eq!(
        p.handle_event(&key(KeyCode::Enter)),
        Some(PaletteAction::Execute("replay".into()))
    );
}

#[test]
fn modal_stack_push_render_escape() {
    use ftui_widgets::modal::{ModalStack, WidgetModalEntry};
    use ftui_widgets::paragraph::Paragraph;
    let mut ms = ModalStack::new();
    ms.push(Box::new(WidgetModalEntry::new(Paragraph::new("are you sure?"))));
    ms.push(Box::new(WidgetModalEntry::new(Paragraph::new("second"))));
    assert_eq!(ms.depth(), 2);
    let out = render(40, 10, |f| ms.render(f, Rect::new(0, 0, 40, 10)));
    assert!(screen_has(&out, "second"), "{out:#?}");
    // Escape closes the top modal. NB: handle_event takes an Option<HitTestResult>
    // for mouse routing, which a Model cannot get from the runtime (see hit test).
    assert!(ms.handle_event(&key(KeyCode::Escape), None).is_some());
    assert_eq!(ms.depth(), 1);
}

#[test]
fn dialog_confirm_exists() {
    use ftui_widgets::modal::Dialog;
    let _d = Dialog::confirm("Scope", "Add example.com to scope?");
}

#[test]
fn toasts_via_notification_queue() {
    use ftui_widgets::notification_queue::NotificationStack;
    use ftui_widgets::{NotificationPriority, NotificationQueue, QueueConfig, Toast};
    let mut q = NotificationQueue::new(QueueConfig::default());
    q.push(Toast::new("flow saved"), NotificationPriority::Normal);
    let _ = q.tick(std::time::Duration::from_millis(16));
    let out = render(60, 10, |f| NotificationStack::new(&q).render(Rect::new(0, 0, 60, 10), f));
    assert!(screen_has(&out, "flow saved"), "{out:#?}");
}

#[test]
fn keymap_chords_dispatch_toml_and_help_from_keymap() {
    #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    enum A {
        Save,
        Quit,
    }
    let mut map: KeyMap<A> = KeyMap::default();
    let id = map.bind(Chord::parse("ctrl+x ctrl+s").unwrap(), A::Save);
    map.set_label(id, "save");
    let q = map.bind(Chord::parse("q").unwrap(), A::Quit);
    map.set_label(q, "quit");
    // Chords through the dispatcher.
    let mut d = KeyDispatcher::new(map.clone());
    let now = Instant::now();
    let ctrl = |c| KeyEvent::new(KeyCode::Char(c)).with_modifiers(Modifiers::CTRL);
    let r1 = d.feed(&ctrl('x'), now);
    assert!(matches!(r1.as_slice(), [Dispatch::Pending { .. }]), "{r1:?}");
    let r2 = d.feed(&ctrl('s'), now);
    assert!(matches!(r2.as_slice(), [Dispatch::Action { action: A::Save, .. }]), "{r2:?}");
    // TOML file format (needs ftui-core feature `serde`).
    let text = toml::to_string(&map).expect("to toml");
    let back: KeyMap<A> = toml::from_str(&text).expect("from toml");
    assert_eq!(back.bindings().len(), 2);
    // Help overlay generated from the keymap.
    let help = ftui_widgets::help::Help::from_keymap(&map, &[]);
    assert_eq!(help.entries().len(), 2);
    let out = render(60, 3, |f| Widget::render(&help, Rect::new(0, 0, 60, 3), f));
    assert!(screen_has(&out, "save"), "{out:#?}\n{text}");
}

// ---------------------------------------------------------------- layout, panes, misc

#[test]
fn layout_constraints_flex() {
    use ftui_layout::{Constraint, Flex};
    let r = Flex::horizontal()
        .constraints([Constraint::Percentage(60.0), Constraint::Fill])
        .split(Rect::new(0, 0, 100, 10));
    assert_eq!(r[0].width + r[1].width, 100);
    let v = Flex::vertical()
        .constraints([Constraint::Fixed(1), Constraint::Fill, Constraint::Fixed(2)])
        .split(Rect::new(0, 0, 100, 10));
    assert_eq!(v[1].height, 7);
}

#[test]
fn pane_splitting_tree() {
    use ftui_layout::pane::{
        PaneLeaf, PaneOperation, PanePlacement, PaneSplitRatio, PaneTree, SplitAxis,
    };
    let mut t = PaneTree::singleton("flows");
    let root = t.root();
    t.apply_operation(
        1,
        PaneOperation::SplitLeaf {
            target: root,
            axis: SplitAxis::Horizontal,
            ratio: PaneSplitRatio::new(3, 2).unwrap(),
            placement: PanePlacement::ExistingFirst,
            new_leaf: PaneLeaf::new("detail"),
        },
    )
    .expect("split");
    let layout = t.solve_layout(Rect::new(0, 0, 100, 40)).expect("solve");
    assert!(layout.iter().count() >= 3);
}

#[test]
fn scrollbar_and_status_line() {
    use ftui_widgets::scrollbar::{Scrollbar, ScrollbarOrientation, ScrollbarState};
    use ftui_widgets::{StatusItem, StatusLine};
    let mut st = ScrollbarState::new(1000, 500, 10);
    let out = render(1, 10, |f| {
        StatefulWidget::render(
            &Scrollbar::new(ScrollbarOrientation::VerticalRight),
            Rect::new(0, 0, 1, 10),
            f,
            &mut st,
        )
    });
    assert!(out.iter().any(|r| !r.trim().is_empty()));
    let out = render(60, 1, |f| {
        StatusLine::new()
            .left(StatusItem::text("K:1"))
            .right(StatusItem::key_hint("q", "quit"))
            .render(Rect::new(0, 0, 60, 1), f)
    });
    assert!(screen_has(&out, "K:1") && screen_has(&out, "quit"), "{out:#?}");
}

#[test]
fn focus_manager_cycles() {
    use ftui_widgets::focus::{FocusManager, FocusNode};
    let mut fm = FocusManager::new();
    fm.graph_mut().insert(FocusNode::new(1, Rect::new(0, 0, 10, 1)));
    fm.graph_mut().insert(FocusNode::new(2, Rect::new(0, 1, 10, 1)));
    fm.focus(1);
    assert!(fm.focus_next());
    assert_eq!(fm.current(), Some(2));
}

#[test]
fn osc52_clipboard_writes_escape_sequence() {
    use ftui_core::terminal_capabilities::TerminalCapabilities;
    use ftui_extras::clipboard::{Clipboard, ClipboardSelection};
    // ftui-extras feature `clipboard`. Capability-gated: build caps that claim
    // OSC 52 so the escape path is exercised.
    let mut caps = TerminalCapabilities::basic();
    caps.osc52_clipboard = true;
    let cb = Clipboard::detect(caps);
    let mut out = Vec::new();
    cb.set("GET /x", ClipboardSelection::Clipboard, &mut out).expect("set");
    let s = String::from_utf8_lossy(&out);
    assert!(s.contains("\x1b]52;"), "{s:?}");
}

#[test]
fn mouse_hit_testing_needs_a_hit_grid_frame() {
    // Works on a frame built with a hit grid...
    let mut pool = GraphemePool::new();
    let mut f = Frame::with_hit_grid(10, 5, &mut pool);
    f.register_hit(Rect::new(2, 2, 3, 1), HitId(9), HitRegion::Content, 42);
    assert_eq!(f.hit_test(3, 2).map(|h| (h.0, h.2)), Some((HitId(9), 42)));
    // ...but the runtime builds its frames with `Frame::from_buffer` (no hit
    // grid), so in a running Program register_hit is a no-op and hit_test is
    // None; the s2 app records this at runtime (`hit_grid_in_runtime_frame=
    // Some(false)` in every runs/*.stats). Widgets' `handle_mouse(.., hit, ..)`
    // need a hit result the Model cannot obtain; hit test from recorded rects.
    let mut pool2 = GraphemePool::new();
    let mut g = Frame::new(10, 5, &mut pool2);
    g.register_hit(Rect::new(2, 2, 3, 1), HitId(9), HitRegion::Content, 42);
    assert!(g.hit_test(3, 2).is_none());
}

#[test]
fn log_viewer_exists() {
    use ftui_widgets::{LogViewer, LogViewerState};
    let mut lv = LogViewer::new(100);
    lv.push("engine started");
    let mut st = LogViewerState::default();
    let out = render(40, 3, |f| lv.render(Rect::new(0, 0, 40, 3), f, &mut st));
    assert!(screen_has(&out, "engine started"), "{out:#?}");
}

// ---------------------------------------------------------------- headless program

#[test]
fn program_simulator_drives_the_spike_model() {
    use ftui_runtime::simulator::ProgramSimulator;
    use teapot_spike_s2::app::{App, Config};
    use teapot_spike_s2::bridge::Shared;
    use teapot_spike_s2::flow::{Flow, Rng};
    let shared = Shared::new(1000, false);
    {
        let mut st = shared.store.lock().unwrap();
        let mut rng = Rng::new(1);
        for i in 1..=500 {
            st.ring.push_back(Flow::synth(i, &mut rng, 0));
        }
    }
    let model = App::new(shared, Config { tick_ms: 0, store_cap: 1000 });
    let mut sim = ProgramSimulator::new(model);
    sim.init();
    sim.inject_events(&[key(KeyCode::Up), key(KeyCode::Up)]);
    let buf = sim.capture_frame(160, 48);
    let out = rows(buf);
    assert!(screen_has(&out, "K:2"), "{out:#?}");
    assert!(screen_has(&out, "     500 "), "{out:#?}");
}

#[test]
fn snapshot_harness_is_a_separate_crate() {
    // `ftui-harness` 0.7.0 exists on crates.io but is not part of the `ftui`
    // facade; it is a dev-dependency here. Snapshots live under
    // tests/snapshots/*.snap and are (re)written with BLESS=1.
    use ftui_harness::{assert_buffer_snapshot, MatchMode};
    use ftui_widgets::{Tab, Tabs, TabsState};
    let mut pool = GraphemePool::new();
    let mut frame = Frame::new(40, 1, &mut pool);
    let mut st = TabsState::default();
    let t = Tabs::new(["Flows", "Leads", "Jobs"].map(Tab::new));
    StatefulWidget::render(&t, Rect::new(0, 0, 40, 1), &mut frame, &mut st);
    let buf = frame.buffer.clone();
    assert_buffer_snapshot("tabs_bar", &buf, env!("CARGO_MANIFEST_DIR"), MatchMode::TrimTrailing);
}
