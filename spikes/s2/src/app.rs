//! The ftui 0.7.0 `Model`: flow list, detail pane, filter line, status line,
//! tab bars, command palette, help modal and toasts, fed by the bridge.

use std::cell::{Cell, RefCell};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ftui_core::event::{Event, KeyCode, KeyEvent, KeyEventKind, Modifiers, MouseEvent, MouseEventKind};
use ftui_core::geometry::Rect;
use ftui_extras::syntax::SyntaxHighlighter;
use ftui_layout::{Constraint, Flex};
use ftui_render::frame::{Frame, HitData, HitId, HitRegion};
use ftui_runtime::subscription::{StopSignal, SubId, Subscription};
use ftui_runtime::{Cmd, Model};
use ftui_style::Style;
use ftui_text::WrapMode;
use ftui_widgets::block::Block;
use ftui_widgets::command_palette::{ActionItem, CommandPalette, PaletteAction};
use ftui_widgets::help::Help;
use ftui_widgets::input::TextInput;
use ftui_widgets::modal::{ModalStack, WidgetModalEntry};
use ftui_widgets::paragraph::Paragraph;
use ftui_widgets::{
    NotificationPriority, NotificationQueue, QueueConfig, RenderItem, StatefulWidget, StatusItem,
    StatusLine, Tab, Tabs, TabsState, Toast, VirtualizedList, VirtualizedListState, Widget,
};

use crate::bridge::Shared;
use crate::flow::{render_flow_row, Flow};
use crate::{mono_ns, set_os_thread_name};

pub enum Msg {
    Key(KeyEvent),
    Mouse(MouseEvent),
    Tick,
    /// From the bridge: the store changed; re-read it. At most one in flight.
    Dirty,
    /// Naive bridge only: one message per engine event.
    NaiveFlow(Flow),
    Other,
}

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        match e {
            Event::Key(k) => Msg::Key(k),
            Event::Mouse(m) => Msg::Mouse(m),
            Event::Tick => Msg::Tick,
            _ => Msg::Other,
        }
    }
}

/// The custom subscription: the only supported route for outside data into a
/// running 0.7.0 program. `run` is called on a runtime-owned thread.
pub struct BridgeSub {
    pub shared: Arc<Shared>,
}

impl Subscription<Msg> for BridgeSub {
    fn id(&self) -> SubId {
        0xB21D_6E00
    }

    fn run(&self, sender: mpsc::Sender<Msg>, stop: StopSignal) {
        set_os_thread_name("s2-bridge");
        let shared = &self.shared;
        if shared.naive {
            // One message per event, no acknowledgement: what NOT to do.
            let mut rev = 0;
            let mut next_seq = 0u64;
            while !stop.is_stopped() {
                if shared.wait_for_rev(&mut rev, Duration::from_millis(20)) {
                    let batch: Vec<Flow> = {
                        let st = shared.store.lock().unwrap();
                        let start = next_seq.max(st.first_seq);
                        let v = st.ring.range((start - st.first_seq) as usize..).copied().collect();
                        next_seq = st.end_seq();
                        v
                    };
                    for f in batch {
                        shared.dirty_sent.fetch_add(1, Ordering::Relaxed);
                        if sender.send(Msg::NaiveFlow(f)).is_err() {
                            return;
                        }
                    }
                }
            }
            return;
        }
        let mut last_sent_rev = 0;
        while !stop.is_stopped() {
            if shared.wait_for_dirty(&mut last_sent_rev, Duration::from_millis(20)) {
                shared.dirty_sent.fetch_add(1, Ordering::Relaxed);
                if sender.send(Msg::Dirty).is_err() {
                    return;
                }
                if shared.winch_wake.load(Ordering::Relaxed) {
                    // SAFETY: plain kill(2) to our own pid.
                    unsafe { libc::kill(libc::getpid(), libc::SIGWINCH) };
                }
            }
        }
    }
}

impl RenderItem for Flow {
    fn render(&self, area: Rect, frame: &mut Frame, selected: bool, skip_rows: u16) {
        if skip_rows > 0 || area.is_empty() {
            return;
        }
        let mut s = String::with_capacity(128);
        render_flow_row(self, &mut frame.buffer, area, selected, &mut s);
    }
}

pub struct Config {
    pub tick_ms: u64,
    pub store_cap: usize,
}

const LIST_HIT: HitId = HitId(7);
const TOP_TABS: [&str; 7] = ["Flows", "Sitemap", "Leads", "Findings", "Jobs", "Sessions", "Scripts"];
const DETAIL_TABS: [&str; 3] = ["Request", "Response", "Timing"];

pub struct App {
    shared: Arc<Shared>,
    cfg: Config,
    view: Vec<Flow>,
    last_seq: u64,
    gaps: u64,
    list: RefCell<VirtualizedListState>,
    follow: bool,
    tail_off: usize,
    filter: TextInput,
    filter_focused: bool,
    top_tabs: TabsState,
    detail_tabs: TabsState,
    palette: CommandPalette,
    modals: ModalStack,
    toasts: NotificationQueue,
    highlighter: SyntaxHighlighter,
    /// Key presses handled. Shown as `K:<n>`: the harness's paint marker.
    keys: u64,
    frames: Cell<u64>,
    view_ns_total: Cell<u64>,
    /// Geometry recorded during view for our own mouse hit testing.
    list_rect: Cell<Rect>,
    /// Result of registering a hit region in the runtime's frame and testing it.
    hit_grid_probe: Cell<Option<bool>>,
    last_tick: Instant,
    pub last_msg: String,
    /// Filled with `summary()` when the program drops the model.
    pub summary_out: Option<Arc<std::sync::Mutex<String>>>,
}

impl Drop for App {
    fn drop(&mut self) {
        if let Some(o) = &self.summary_out {
            *o.lock().unwrap() = self.summary();
        }
    }
}

impl App {
    pub fn new(shared: Arc<Shared>, cfg: Config) -> Self {
        let mut palette = CommandPalette::new().with_title("Command");
        for (id, title) in [
            ("replay", "Replay flow"),
            ("edit", "Edit and send"),
            ("intercept", "Toggle intercept"),
            ("scan", "Scan selection"),
            ("follow", "Toggle follow"),
            ("toast", "Show a toast"),
        ] {
            palette.register_action(ActionItem::new(id, title).with_category("flows"));
        }
        App {
            shared,
            view: Vec::with_capacity(cfg.store_cap + cfg.store_cap / 4 + 1),
            cfg,
            last_seq: 0,
            gaps: 0,
            list: RefCell::new(VirtualizedListState::new()),
            follow: true,
            tail_off: 0,
            filter: TextInput::new().with_placeholder("host or path substring"),
            filter_focused: false,
            top_tabs: TabsState::default(),
            detail_tabs: TabsState::default(),
            palette,
            modals: ModalStack::new(),
            toasts: NotificationQueue::new(QueueConfig::default()),
            highlighter: SyntaxHighlighter::new(),
            keys: 0,
            frames: Cell::new(0),
            view_ns_total: Cell::new(0),
            list_rect: Cell::new(Rect::default()),
            hit_grid_probe: Cell::new(None),
            last_tick: Instant::now(),
            last_msg: String::new(),
            summary_out: None,
        }
    }

    pub fn frames(&self) -> u64 {
        self.frames.get()
    }

    pub fn summary(&self) -> String {
        format!(
            "frames={} avg_view_us={} view_len={} gaps={} hit_grid_in_runtime_frame={:?}",
            self.frames.get(),
            self.view_ns_total.get() / self.frames.get().max(1) / 1000,
            self.view.len(),
            self.gaps,
            self.hit_grid_probe.get()
        )
    }

    fn sync_from_store(&mut self) {
        // Ack first so a commit racing this read raises a fresh Dirty.
        self.shared.ack();
        let filter = self.filter.value().to_string();
        let before = self.view.len();
        {
            let st = self.shared.store.lock().unwrap();
            if self.last_seq < st.first_seq {
                // Fell behind the ring: reload the snapshot.
                if self.last_seq != 0 {
                    self.gaps += 1;
                }
                self.view.clear();
                self.view.extend(st.ring.iter().filter(|f| f.matches(&filter)));
            } else {
                let start = (self.last_seq - st.first_seq) as usize;
                // Make room *before* extending, so a burst after a stall never
                // grows the Vec past its reserved capacity (first stall runs
                // showed a one-time +2 MiB step from exactly that).
                let incoming = st.ring.len() - start;
                let cap = self.cfg.store_cap;
                if self.view.len() + incoming > cap + cap / 4 {
                    let d = (self.view.len() + incoming - cap).min(self.view.len());
                    self.view.drain(..d);
                    if !self.follow {
                        let ls = self.list.get_mut();
                        if let Some(sel) = ls.selected {
                            ls.select(Some(sel.saturating_sub(d)));
                        }
                    }
                }
                self.view
                    .extend(st.ring.range(start..).filter(|f| f.matches(&filter)));
            }
            self.last_seq = st.end_seq();
        }
        let _ = before;
        self.trim();
    }

    fn refilter(&mut self) {
        self.view.clear();
        self.last_seq = 0;
        self.gaps = self.gaps.saturating_sub(0);
        let filter = self.filter.value().to_string();
        let st = self.shared.store.lock().unwrap();
        self.view.extend(st.ring.iter().filter(|f| f.matches(&filter)));
        self.last_seq = st.end_seq();
        drop(st);
        self.tail_off = 0;
        self.list.get_mut().select(None);
    }

    fn trim(&mut self) {
        let cap = self.cfg.store_cap;
        if self.view.len() > cap + cap / 4 {
            let drop_n = self.view.len() - cap;
            self.drop_front(drop_n);
        }
    }

    fn drop_front(&mut self, drop_n: usize) {
        self.view.drain(..drop_n);
        if !self.follow {
            let st = self.list.get_mut();
            if let Some(sel) = st.selected {
                st.select(Some(sel.saturating_sub(drop_n)));
            }
        }
    }

    fn selected_flow(&self) -> Option<&Flow> {
        if self.view.is_empty() {
            return None;
        }
        let idx = if self.follow {
            self.view.len() - 1 - self.tail_off.min(self.view.len() - 1)
        } else {
            self.list.borrow().selected?
        };
        self.view.get(idx)
    }

    fn on_key(&mut self, k: KeyEvent) -> Cmd<Msg> {
        if k.kind != KeyEventKind::Press {
            return Cmd::none();
        }
        self.keys += 1;
        let ev = Event::Key(k);
        if k.modifiers.contains(Modifiers::CTRL) && k.code == KeyCode::Char('c') {
            return Cmd::quit();
        }
        if !self.modals.is_empty() {
            if let Some(r) = self.modals.handle_event(&ev, None) {
                self.last_msg = format!("modal closed: {:?}", r.id);
            }
            return Cmd::none();
        }
        if self.palette.is_visible() {
            match self.palette.handle_event(&ev) {
                Some(PaletteAction::Execute(id)) => {
                    self.last_msg = format!("palette: {id}");
                    if id == "follow" {
                        self.follow = !self.follow;
                    }
                    if id == "toast" {
                        self.toasts.push(Toast::new("from palette"), NotificationPriority::Normal);
                    }
                }
                Some(PaletteAction::Dismiss) => self.last_msg = "palette dismissed".into(),
                None => {}
            }
            return Cmd::none();
        }
        if self.filter_focused {
            match k.code {
                KeyCode::Escape | KeyCode::Enter => {
                    self.filter_focused = false;
                    self.filter.set_focused(false);
                    return Cmd::none();
                }
                KeyCode::Up | KeyCode::Down => {} // fall through to list
                _ => {
                    let before = self.filter.value().to_string();
                    self.filter.handle_event(&ev);
                    if self.filter.value() != before {
                        self.refilter();
                    }
                    return Cmd::none();
                }
            }
        }
        let n = self.view.len();
        match k.code {
            KeyCode::Char('q') => return Cmd::quit(),
            KeyCode::Up => {
                if self.follow {
                    self.tail_off = (self.tail_off + 1).min(n.saturating_sub(1));
                } else {
                    self.list.get_mut().select_previous(n);
                }
            }
            KeyCode::Down => {
                if self.follow {
                    self.tail_off = self.tail_off.saturating_sub(1);
                } else {
                    self.list.get_mut().select_next(n);
                }
            }
            KeyCode::Char('f') => {
                self.follow = !self.follow;
                if !self.follow {
                    let idx = n.saturating_sub(1 + self.tail_off);
                    self.list.get_mut().select(Some(idx));
                }
            }
            KeyCode::Char('/') => {
                self.filter_focused = true;
                self.filter.set_focused(true);
            }
            KeyCode::Char(':') => self.palette.open(),
            KeyCode::Char('?') => {
                let help = Help::new()
                    .entry("↑/↓", "move")
                    .entry("f", "follow")
                    .entry("/", "filter")
                    .entry(":", "palette")
                    .entry("S", "stall UI 10 s")
                    .entry("W", "stall store writer 10 s")
                    .entry("esc", "close");
                self.modals.push(Box::new(WidgetModalEntry::new(help)));
            }
            KeyCode::Char('t') => {
                self.toasts
                    .push(Toast::new("toast: something happened"), NotificationPriority::Normal);
            }
            KeyCode::Tab => {
                self.top_tabs.next(TOP_TABS.len());
            }
            KeyCode::Char(']') => {
                self.detail_tabs.next(DETAIL_TABS.len());
            }
            KeyCode::Char('[') => {
                self.detail_tabs.previous(DETAIL_TABS.len());
            }
            KeyCode::Char('S') => {
                // Stall test (a): block the UI thread for 10 s.
                std::thread::sleep(Duration::from_secs(10));
            }
            KeyCode::Char('W') => {
                // Stall test (b): stop the store consumer for 10 s.
                self.shared
                    .writer_stall_until
                    .store(mono_ns() + 10_000_000_000, Ordering::Relaxed);
            }
            _ => {}
        }
        Cmd::none()
    }

    fn on_mouse(&mut self, m: MouseEvent) {
        // The runtime's frame has no hit grid in 0.7.0 (probe below), so hit
        // testing is done against geometry recorded during `view`.
        let r = self.list_rect.get();
        let inside = m.x >= r.x && m.x < r.right() && m.y >= r.y && m.y < r.bottom();
        if !inside {
            return;
        }
        let n = self.view.len();
        match m.kind {
            MouseEventKind::ScrollUp => {
                self.follow = false;
                self.list.get_mut().scroll(-3, n);
            }
            MouseEventKind::ScrollDown => self.list.get_mut().scroll(3, n),
            MouseEventKind::Down(_) => {
                self.follow = false;
                let st = self.list.get_mut();
                let idx = st.scroll_offset() + (m.y - r.y) as usize;
                if idx < n {
                    st.select(Some(idx));
                }
            }
            _ => {}
        }
    }
}

impl Model for App {
    type Message = Msg;

    fn init(&mut self) -> Cmd<Msg> {
        self.refilter();
        if self.cfg.tick_ms > 0 {
            Cmd::tick(Duration::from_millis(self.cfg.tick_ms))
        } else {
            Cmd::none()
        }
    }

    fn update(&mut self, msg: Msg) -> Cmd<Msg> {
        match msg {
            Msg::Key(k) => return self.on_key(k),
            Msg::Mouse(m) => self.on_mouse(m),
            Msg::Dirty => self.sync_from_store(),
            Msg::NaiveFlow(f) => {
                if f.matches(self.filter.value()) {
                    self.view.push(f);
                }
                self.trim();
            }
            Msg::Tick => {
                let dt = self.last_tick.elapsed();
                self.last_tick = Instant::now();
                let _ = self.toasts.tick(dt);
            }
            Msg::Other => {}
        }
        Cmd::none()
    }

    fn view(&self, frame: &mut Frame) {
        let t0 = mono_ns();
        let w = frame.buffer.width();
        let h = frame.buffer.height();
        let area = Rect::new(0, 0, w, h);
        let rows = Flex::vertical()
            .constraints([
                Constraint::Fixed(1),
                Constraint::Fill,
                Constraint::Fixed(1),
                Constraint::Fixed(1),
                Constraint::Fixed(1),
            ])
            .split(area);

        // Top tab bar.
        let tabs = Tabs::new(TOP_TABS.iter().map(|t| Tab::new(*t)))
            .active_style(Style::new().bold().reverse());
        let mut ts = self.top_tabs.clone();
        StatefulWidget::render(&tabs, rows[0], frame, &mut ts);

        // Body: list | detail.
        let cols = Flex::horizontal()
            .constraints([Constraint::Percentage(62.0), Constraint::Fill])
            .split(rows[1]);
        let list_area = cols[0];
        self.list_rect.set(list_area);

        // Probe: does the runtime's frame carry a hit grid in 0.7.0?
        if self.hit_grid_probe.get().is_none() {
            frame.register_hit(Rect::new(0, 0, 1, 1), LIST_HIT, HitRegion::Content, HitData::default());
            self.hit_grid_probe.set(Some(frame.hit_test(0, 0).is_some()));
        }

        {
            let mut st = self.list.borrow_mut();
            if self.follow && !self.view.is_empty() {
                let idx = self.view.len() - 1 - self.tail_off.min(self.view.len() - 1);
                st.select(Some(idx));
            }
            let list = VirtualizedList::new(&self.view)
                .fixed_height(1)
                .show_scrollbar(true);
            list.render(list_area, frame, &mut st);
        }

        // Detail pane: tabs + wrapped, highlighted text.
        let detail_block = Block::bordered().title("detail");
        let inner = detail_block.inner(cols[1]);
        detail_block.render(cols[1], frame);
        let drows = Flex::vertical()
            .constraints([Constraint::Fixed(1), Constraint::Fill])
            .split(inner);
        let dtabs = Tabs::new(DETAIL_TABS.iter().map(|t| Tab::new(*t)))
            .active_style(Style::new().bold().underline());
        let mut dts = self.detail_tabs.clone();
        StatefulWidget::render(&dtabs, drows[0], frame, &mut dts);
        if let Some(f) = self.selected_flow() {
            let text = f.detail_text();
            let body_at = text.find('{').unwrap_or(text.len());
            let mut t = ftui_text::Text::raw(&text[..body_at]);
            let body = self.highlighter.highlight(&text[body_at..], "json");
            for line in body.lines() {
                t.push_line(line.clone());
            }
            Paragraph::new(t).wrap(WrapMode::WordChar).render(drows[1], frame);
        }

        // Filter line.
        let frow = rows[2];
        let label = if self.filter_focused { "filter> " } else { "filter: " };
        let lw = label.len() as u16;
        Paragraph::new(label).render(Rect::new(frow.x, frow.y, lw, 1), frame);
        self.filter
            .render(Rect::new(frow.x + lw, frow.y, frow.width.saturating_sub(lw), 1), frame);

        // Status line. K:<n> is the harness's marker.
        let now = mono_ns();
        let lag_ms = self
            .view
            .last()
            .map(|f| now.saturating_sub(f.born_ns) / 1_000_000)
            .unwrap_or(0);
        let left = format!("K:{} ", self.keys);
        let mid = format!(
            "flows {} shown {} {} dirty {}/{} lag {}ms gaps {}",
            self.shared.committed.load(Ordering::Relaxed),
            self.view.len(),
            if self.follow { "follow" } else { "fixed" },
            self.shared.dirty_sent.load(Ordering::Relaxed),
            self.shared.dirty_acked.load(Ordering::Relaxed),
            lag_ms,
            self.gaps
        );
        StatusLine::new()
            .left(StatusItem::text(&left))
            .center(StatusItem::text(&mid))
            .right(StatusItem::text(&self.last_msg))
            .style(Style::new().reverse())
            .render(rows[3], frame);
        StatusLine::new()
            .left(StatusItem::key_hint("/", "filter"))
            .left(StatusItem::key_hint(":", "palette"))
            .left(StatusItem::key_hint("?", "help"))
            .left(StatusItem::key_hint("f", "follow"))
            .left(StatusItem::key_hint("t", "toast"))
            .left(StatusItem::key_hint("q", "quit"))
            .render(rows[4], frame);

        // Overlays.
        if self.palette.is_visible() {
            self.palette.render(area, frame);
        }
        if !self.modals.is_empty() {
            self.modals.render(frame, area);
        }
        ftui_widgets::notification_queue::NotificationStack::new(&self.toasts)
            .margin(1)
            .render(area, frame);

        self.frames.set(self.frames.get() + 1);
        self.view_ns_total
            .set(self.view_ns_total.get() + (mono_ns() - t0));
    }

    fn subscriptions(&self) -> Vec<Box<dyn Subscription<Msg>>> {
        vec![Box::new(BridgeSub {
            shared: self.shared.clone(),
        })]
    }
}
