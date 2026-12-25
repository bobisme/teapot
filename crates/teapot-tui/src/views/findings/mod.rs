//! The Findings view (plan 4, 9.15, 10.1).
//!
//! The findings of the project grouped by severity, with a detail pane
//! beside (or under) the list. The view is a client of the engine like every
//! other: each read and each action is one registry command through the
//! command client, run on a worker (`findings list`, `findings show`,
//! `findings dismiss`, `findings repro --verify`). It never reads the store,
//! and it has no way to ask for a value: `findings show` is always sent
//! without `--values`, so a masked value is drawn masked and no key unmasks
//! it (notes/m5-plan-fixes.md, question 9).
//!
//! # The list
//!
//! One section per severity, worst first (`critical`, `high`, `medium`,
//! `low`, `info`); a section with no findings is left out. A section's
//! header names how many findings it holds (and, grouped, how many groups).
//! Findings of one check at the same point on several endpoints are one row
//! (`findings list` groups them; `u` lists every finding instead). Each
//! section is its own `findings list --severity S` read, [`PAGE`] rows at a
//! time: the next page is asked when the selection comes within [`PREFETCH`]
//! rows of the end of what is held, never every page at once, and at most
//! [`MAX_SECTION_ROWS`] rows of a section are held. Only the rows on screen
//! are built when drawing, so 1,000 findings draw as many rows as fit.
//! The first line counts the findings by severity, from the engine's count,
//! whatever has been read. By default the open findings are listed; `s`
//! cycles open, dismissed and all. In all, a row shows the state of its
//! first finding.
//!
//! # The detail pane
//!
//! `findings show` of the selected finding, read when the selection settles:
//! title, check, severity, confidence and state, the endpoint, the point
//! (its name, never a value), how often it was seen and by which jobs, the
//! description, the remediation, the reproduction (state, flow, whether it
//! was verified) and the evidence flows with their roles. Enter on an
//! evidence (or reproduction) flow shows it in Flows.
//!
//! # Keys (context `findings`)
//!
//! | Key | Does |
//! |---|---|
//! | `5` (in Flows, Scripts, Sitemap, Sessions) / `1` `2` `3` `4` | show this view / Flows / Scripts / Sitemap / Sessions |
//! | `j` `k` Down Up, `PageUp` `PageDown`, Home End, `g g` `G` | move in the list; in the detail pane, between its flows (`PageUp` `PageDown` scroll) |
//! | Tab / Shift-Tab | move the keys between the list and the detail pane |
//! | Enter | in the list: the detail pane; on a flow in the detail pane: show it in Flows |
//! | `d` | dismiss the selected finding: asks for a reason, then `findings dismiss` |
//! | `f` | mark the selected finding fixed: asks for a reason, then `findings fix` |
//! | `o` | open the selected fixed or dismissed finding again: asks for a reason, then `findings reopen` |
//! | `v` | `findings repro --verify` on the selected finding: one request; a request that is not GET or HEAD asks first (level 2) |
//! | `x` | export: opens the `:` line with `findings export ` typed (also in the palette) |
//! | `s` | cycle the state shown: open, dismissed, all |
//! | `u` | list one row per finding, or grouped again |
//! | Ctrl-R | read again |
//!
//! Each action puts the command's result, or its refusal (message, reason
//! code and fix), on the status line. A group's row stands for its first
//! finding: `d` and `v` act on that one.
//!
//! The list is read again every [`REFRESH`] of tick time while the view is
//! shown, unless the person has paged past the first page of a section
//! (Ctrl-R reads again whenever they choose); the selection stays on the
//! same finding.
//!
//! Mouse: a click on a row selects it; the wheel over the list moves.
//!
//! # Hostile text
//!
//! Titles, check ids, hosts, paths, point names, descriptions, remediation,
//! reasons and evidence notes come from checks and targets. Every one is
//! drawn through the grid adapter's fitter (`render_backend::grid::fit`):
//! control, bidirectional and invisible characters shown as escapes, cut
//! with `…`. Long texts are read from at most [`MAX_TEXT_CHARS`] characters
//! and shown in at most [`MAX_TEXT_LINES`] lines.
//!
//! Owner: bn-3u30 (M5, notes/m5-layout.md).

mod dialog;
mod draw;
mod load;

use std::cell::Cell;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use teapot_api::commands::findings::{
    FindingDetail, FindingDismissed, FindingListRow, FindingStateChanged,
};
use teapot_api::registry::{CommandError, WILL_DO, reason};

pub use self::dialog::NAME as DIALOG;
use self::load::{Done, DoneKind, Inbox};
use crate::app::actions::{ActionGroup, ActionId};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::hit::wheel_over_any;
use crate::render_backend::{Cmd, Mouse, MouseButton, MouseKind, Role};
use crate::shell::toasts::Level;
use crate::views::View;

/// The action that shows the view.
pub const SHOW: ActionId = "findings-view.show";
/// The action that takes in what a worker read or ran.
pub const ARRIVED: ActionId = "findings-view.arrived";
/// The reason prompt's Enter: dismiss with the reason it took.
pub const DISMISS_CHOSEN: ActionId = "findings-view.dismiss-chosen";
/// The reason prompt's Enter for a fix: `findings fix` with the reason.
pub const FIX_CHOSEN: ActionId = "findings-view.fix-chosen";
/// The reason prompt's Enter for a reopen: `findings reopen` with the reason.
pub const REOPEN_CHOSEN: ActionId = "findings-view.reopen-chosen";

/// The view's movement keys: one footer hint and one help row.
pub const MOVE: ActionGroup = ActionGroup {
    chord: "↑↓",
    hint: "move",
    help: "Move: j/k or Up/Down, PageUp/PageDown, Home/End (g g, G); in the detail pane, \
           between its flows",
};

/// Hit target of the list's area (the wheel).
pub const LIST_PANE: &str = "findings.list";
/// Hit target of a list line; the index is the line.
pub const LIST_ROW: &str = "findings.row";

/// The severities, worst first: one section each.
pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
/// Rows of one `findings list` page.
pub const PAGE: u32 = 100;
/// The next page is asked when the selection is this close to the end.
pub const PREFETCH: usize = 10;
/// Most rows held for one severity, every page together.
pub const MAX_SECTION_ROWS: usize = 2_000;
/// Most flows (reproduction and evidence) listed in the detail pane.
pub const MAX_LINKS: usize = 64;
/// Characters read from one long text (a description, a note).
pub const MAX_TEXT_CHARS: usize = 8_192;
/// Lines one long text takes in the detail pane.
pub const MAX_TEXT_LINES: usize = 40;
/// How often the list is read again, on the TUI's tick.
pub const REFRESH: Duration = Duration::from_secs(10);

/// Which findings the view lists (`findings list --state`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StateFilter {
    /// Open findings (the default).
    #[default]
    Open,
    /// Dismissed findings.
    Dismissed,
    /// Every state.
    All,
}

impl StateFilter {
    /// The `--state` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Dismissed => "dismissed",
            Self::All => "all",
        }
    }

    const fn next(self) -> Self {
        match self {
            Self::Open => Self::Dismissed,
            Self::Dismissed => Self::All,
            Self::All => Self::Open,
        }
    }
}

/// Where the keys act.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Focus {
    /// The findings list.
    #[default]
    List,
    /// The detail pane (its flows).
    Detail,
}

/// One line of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListLine {
    /// A severity's header (the severity's index).
    Header(usize),
    /// A finding: the severity's index and the row's.
    Row(usize, usize),
    /// More rows of this severity exist than are held, or are being read.
    More(usize),
    /// This severity's rows could not be read.
    Problem(usize),
}

/// One severity's rows.
#[derive(Debug, Default)]
struct Section {
    read: bool,
    loading: bool,
    problem: Option<String>,
    /// Findings the filters match (the engine's count).
    total: u64,
    /// Groups, when grouped.
    groups: Option<u64>,
    rows: Vec<FindingListRow>,
    more: bool,
}

impl Section {
    /// Lines the section takes; `failed` says every section failed, which
    /// the empty state words once instead of five times.
    fn lines(&self, failed: bool) -> usize {
        if self.rows.is_empty() && (self.problem.is_none() || failed) {
            return 0;
        }
        1 + self.rows.len() + usize::from(self.more || self.problem.is_some())
    }
}

/// The Findings view. See the module docs.
#[derive(Debug)]
pub struct FindingsView {
    sections: [Section; 5],
    state: StateFilter,
    ungrouped: bool,
    /// Bumped by every fresh read; a page of an older read is dropped.
    generation: u64,
    started: bool,
    /// `findings list` calls sent.
    asked: u64,
    /// `findings show` calls sent.
    shown_asked: u64,
    selected: usize,
    /// The finding the selection is on, so a re-read keeps it.
    selected_id: Option<i64>,
    /// The person has moved: a re-read keeps their place.
    moved: bool,
    focus: Focus,
    detail: Option<(i64, Result<FindingDetail, String>)>,
    detail_loading: Option<i64>,
    link: usize,
    detail_scroll: Cell<usize>,
    detail_page: Cell<usize>,
    list_offset: Cell<usize>,
    list_page: Cell<usize>,
    built: Cell<usize>,
    inbox: Arc<Mutex<Inbox>>,
    /// A flow Enter asked Flows to show, once its filter lands.
    pending_open: Option<u64>,
    wait: Duration,
    refresh: Duration,
}

impl Default for FindingsView {
    fn default() -> Self {
        Self {
            sections: Default::default(),
            state: StateFilter::Open,
            ungrouped: false,
            generation: 0,
            started: false,
            asked: 0,
            shown_asked: 0,
            selected: 0,
            selected_id: None,
            moved: false,
            focus: Focus::List,
            detail: None,
            detail_loading: None,
            link: 0,
            detail_scroll: Cell::new(0),
            detail_page: Cell::new(1),
            list_offset: Cell::new(0),
            list_page: Cell::new(1),
            built: Cell::new(0),
            inbox: Arc::default(),
            pending_open: None,
            wait: Duration::ZERO,
            refresh: REFRESH,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FindingsView {
    // --- what tests and other bones read ---------------------------------

    /// The state shown.
    #[must_use]
    pub const fn state_filter(&self) -> StateFilter {
        self.state
    }

    /// Whether every finding has its own row.
    #[must_use]
    pub const fn ungrouped(&self) -> bool {
        self.ungrouped
    }

    /// Where the keys act.
    #[must_use]
    pub const fn focus(&self) -> Focus {
        self.focus
    }

    /// Rows held, every severity together.
    #[must_use]
    pub fn rows_held(&self) -> usize {
        self.sections.iter().map(|s| s.rows.len()).sum()
    }

    /// Rows the last draw built: never more than fitted on screen.
    #[must_use]
    pub const fn rows_built(&self) -> usize {
        self.built.get()
    }

    /// The engine's count of the findings of severity `severity` (an index
    /// of [`SEVERITIES`]), once read.
    #[must_use]
    pub fn total(&self, severity: usize) -> Option<u64> {
        self.sections
            .get(severity)
            .filter(|s| s.read && s.problem.is_none())
            .map(|s| s.total)
    }

    /// `findings list` calls sent so far.
    #[must_use]
    pub const fn list_calls(&self) -> u64 {
        self.asked
    }

    /// `findings show` calls sent so far.
    #[must_use]
    pub const fn show_calls(&self) -> u64 {
        self.shown_asked
    }

    /// The id of the selected finding (a group: its first).
    #[must_use]
    pub fn selected_id(&self) -> Option<i64> {
        self.selected_row().map(|r| r.id)
    }

    /// The finding the detail pane shows, once read.
    #[must_use]
    pub fn detail(&self) -> Option<&FindingDetail> {
        let id = self.selected_id()?;
        match &self.detail {
            Some((d, Ok(detail))) if *d == id => Some(detail),
            _ => None,
        }
    }

    /// The flows Enter can open in the detail pane, in order: the
    /// reproduction's, then each evidence flow's.
    #[must_use]
    pub fn links(&self) -> Vec<u64> {
        self.detail().map_or_else(Vec::new, draw::links_of)
    }

    /// The selected flow of the detail pane.
    #[must_use]
    pub const fn link_selected(&self) -> usize {
        self.link
    }

    /// Sets the period of the periodic re-read (default [`REFRESH`]); for
    /// tests.
    pub const fn set_refresh(&mut self, every: Duration) {
        self.refresh = every;
    }

    // --- lines ---------------------------------------------------------------

    /// Lines the list has.
    #[must_use]
    pub fn line_count(&self) -> usize {
        let failed = self.every_read_failed();
        self.sections.iter().map(|s| s.lines(failed)).sum()
    }

    /// Whether every severity's read failed and nothing is held.
    fn every_read_failed(&self) -> bool {
        self.sections
            .iter()
            .all(|s| s.problem.is_some() && s.rows.is_empty())
    }

    /// Line `at` of the list.
    #[must_use]
    pub fn line_at(&self, at: usize) -> Option<ListLine> {
        let mut at = at;
        let failed = self.every_read_failed();
        for (s, section) in self.sections.iter().enumerate() {
            let n = section.lines(failed);
            if at >= n {
                at -= n;
                continue;
            }
            if at == 0 {
                return Some(ListLine::Header(s));
            }
            let rows = section.rows.len();
            return Some(if at <= rows {
                ListLine::Row(s, at - 1)
            } else if section.problem.is_some() {
                ListLine::Problem(s)
            } else {
                ListLine::More(s)
            });
        }
        None
    }

    fn line_of_row(&self, severity: usize, row: usize) -> usize {
        let failed = self.every_read_failed();
        let before: usize = self.sections[..severity]
            .iter()
            .map(|s| s.lines(failed))
            .sum();
        before + 1 + row
    }

    fn row_at(&self, at: usize) -> Option<(usize, usize)> {
        match self.line_at(at)? {
            ListLine::Row(s, i) => Some((s, i)),
            _ => None,
        }
    }

    fn selected_row(&self) -> Option<&FindingListRow> {
        let (s, i) = self.row_at(self.selected)?;
        self.sections[s].rows.get(i)
    }

    /// The first line that is a finding.
    fn first_row_line(&self) -> Option<usize> {
        (0..self.line_count()).find(|&l| self.row_at(l).is_some())
    }

    /// Moves the selection by `delta` findings (headers are skipped).
    fn step(&mut self, delta: isize) {
        let n = self.line_count();
        if n == 0 {
            return;
        }
        let mut at = self.selected.min(n - 1);
        let mut left = delta.unsigned_abs();
        while left > 0 {
            let next = if delta < 0 {
                at.checked_sub(1)
            } else {
                Some(at + 1).filter(|&a| a < n)
            };
            let Some(next) = next else { break };
            at = next;
            if self.row_at(at).is_some() {
                left -= 1;
            }
        }
        self.selected = at;
        self.snap(delta >= 0);
        self.moved = true;
        self.selected_id = self.selected_id_now();
    }

    fn selected_id_now(&self) -> Option<i64> {
        self.selected_row().map(|r| r.id)
    }

    /// Puts the selection on a finding: the nearest in `forward` direction,
    /// else the other.
    fn snap(&mut self, forward: bool) {
        if self.row_at(self.selected).is_some() {
            return;
        }
        let n = self.line_count();
        let from = self.selected.min(n.saturating_sub(1));
        let found = if forward {
            (from..n)
                .find(|&l| self.row_at(l).is_some())
                .or_else(|| (0..from).rev().find(|&l| self.row_at(l).is_some()))
        } else {
            (0..=from)
                .rev()
                .find(|&l| self.row_at(l).is_some())
                .or_else(|| (from..n).find(|&l| self.row_at(l).is_some()))
        };
        if let Some(l) = found {
            self.selected = l;
        }
    }

    /// After rows changed: the selection stays on the same finding when the
    /// person has moved, else it is the first.
    fn relocate(&mut self) {
        if self.moved
            && let Some(id) = self.selected_id
        {
            for (s, section) in self.sections.iter().enumerate() {
                if let Some(i) = section.rows.iter().position(|r| r.id == id) {
                    self.selected = self.line_of_row(s, i);
                    return;
                }
            }
        }
        if self.moved {
            self.snap(true);
            self.selected_id = self.selected_id_now();
            return;
        }
        self.selected = self.first_row_line().unwrap_or(0);
        self.selected_id = None;
    }

    fn all_read(&self) -> bool {
        self.sections.iter().all(|s| s.read)
    }

    fn any_loading(&self) -> bool {
        self.sections.iter().any(|s| s.loading)
    }

    /// Paged past the first page of a section: a re-read would lose it.
    fn paged_deep(&self) -> bool {
        let page = usize::try_from(PAGE).unwrap_or(usize::MAX);
        self.sections.iter().any(|s| s.rows.len() > page)
    }

    fn reset(&mut self) {
        // What is in flight stays so: one read a section at a time.
        for section in &mut self.sections {
            *section = Section {
                loading: section.loading,
                ..Section::default()
            };
        }
        self.selected = 0;
        self.selected_id = None;
        self.moved = false;
        self.detail = None;
        self.link = 0;
        self.detail_scroll.set(0);
        self.list_offset.set(0);
    }
}

// ---- the app's slots --------------------------------------------------------

impl App {
    /// The Findings view.
    #[must_use]
    pub const fn findings(&self) -> &FindingsView {
        &self.findings
    }

    /// The Findings view, to change it (tests set the re-read's period).
    pub const fn findings_mut(&mut self) -> &mut FindingsView {
        &mut self.findings
    }
}

/// The tick: the first read when the view is shown, then a re-read every
/// [`REFRESH`] of tick time while it is shown and the person has not paged
/// deep.
pub(crate) fn on_tick(app: &mut App, dt: Duration) -> Cmd<Msg> {
    if app.shell().view() != View::Findings {
        return Cmd::None;
    }
    if !app.findings.started {
        return read_all(app);
    }
    let v = &mut app.findings;
    v.wait = v.wait.saturating_add(dt);
    if v.wait >= v.refresh && !v.any_loading() && !v.paged_deep() {
        return read_all(app);
    }
    Cmd::None
}

/// The Dirty slot: a flow Enter asked for is selected once the cleared
/// filter has landed.
pub(crate) fn on_dirty(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.findings.pending_open else {
        return Cmd::None;
    };
    if let Some(cmd) = crate::views::flows::select_flow(app, id) {
        app.findings.pending_open = None;
        return cmd;
    }
    if app.filter().applied().is_some_and(|a| a.text.is_empty()) {
        app.findings.pending_open = None;
        not_listed(app, id);
    }
    Cmd::None
}

fn not_listed(app: &mut App, id: u64) {
    app.toast(
        Level::Info,
        &format!(
            "flow {id} is not in the flow list (hidden as noise or older than the list holds): \
             teapot flows show {id}"
        ),
    );
}

/// The mouse slot: a click on a line selects it; the wheel moves.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> Cmd<Msg> {
    if mouse.kind == MouseKind::Down(MouseButton::Left)
        && let Some(hit) = mouse.hit
        && hit.target == LIST_ROW
    {
        let v = &mut app.findings;
        if v.row_at(hit.index).is_some() {
            v.selected = hit.index;
            v.moved = true;
            v.selected_id = v.selected_id_now();
            v.focus = Focus::List;
            return after_move(app);
        }
        return Cmd::None;
    }
    if let Some(wheel) = wheel_over_any(mouse, &[LIST_PANE, LIST_ROW]) {
        app.findings.step(wheel.rows());
        return after_move(app);
    }
    Cmd::None
}

// ---- reading ----------------------------------------------------------------

fn no_engine(app: &mut App) {
    let why = "no engine is connected".to_owned();
    app.findings.started = true;
    for section in &mut app.findings.sections {
        section.read = true;
        section.loading = false;
        section.problem = Some(why.clone());
    }
}

/// Reads the first page of every severity again (five workers).
fn read_all(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.findings;
    v.started = true;
    v.wait = Duration::ZERO;
    if app.client.is_none() {
        no_engine(app);
        return Cmd::None;
    }
    app.findings.generation += 1;
    let cmds = (0..SEVERITIES.len())
        .map(|s| read_section(app, s, None))
        .collect();
    Cmd::Batch(cmds)
}

/// Reads a page of severity `severity`: the first, or the one after `after`.
/// One read of a severity runs at a time (bn-qf6gq): with one in flight nothing
/// is asked, and its page, of an older generation by then, asks again
/// ([`take_page`]).
fn read_section(app: &mut App, severity: usize, after: Option<i64>) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.findings;
    if v.sections[severity].loading {
        return Cmd::None;
    }
    v.sections[severity].loading = true;
    v.asked += 1;
    let generation = v.generation;
    let (state, ungrouped) = (v.state, v.ungrouped);
    let inbox = Arc::clone(&v.inbox);
    Cmd::task(move || {
        let result = load::read_page(&client, SEVERITIES[severity], state, ungrouped, after);
        lock(&inbox).pages.push(load::SectionPage {
            generation,
            severity,
            append: after.is_some(),
            result,
        });
        Msg::Action(ARRIVED)
    })
}

/// Asks the next page of the selected finding's section when the selection
/// nears the end of what is held.
fn prefetch(app: &mut App) -> Cmd<Msg> {
    let v = &app.findings;
    let Some((s, i)) = v.row_at(v.selected) else {
        return Cmd::None;
    };
    let section = &v.sections[s];
    let near = i.saturating_add(PREFETCH) >= section.rows.len();
    if !near || !section.more || section.loading || section.rows.len() >= MAX_SECTION_ROWS {
        return Cmd::None;
    }
    let Some(after) = section.rows.last().map(|r| r.id) else {
        return Cmd::None;
    };
    read_section(app, s, Some(after))
}

/// Reads the selected finding's detail unless it is held or being read.
fn ensure_detail(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.findings.selected_id() else {
        return Cmd::None;
    };
    let v = &mut app.findings;
    if v.detail_loading.is_some() || v.detail.as_ref().is_some_and(|(d, _)| *d == id) {
        return Cmd::None;
    }
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.findings;
    v.detail_loading = Some(id);
    v.shown_asked += 1;
    let inbox = Arc::clone(&v.inbox);
    Cmd::task(move || {
        let result = load::read_detail(&client, id);
        lock(&inbox).details.push(load::DetailRead { id, result });
        Msg::Action(ARRIVED)
    })
}

/// What follows a move of the selection: its detail, and maybe a page.
fn after_move(app: &mut App) -> Cmd<Msg> {
    app.findings.link = 0;
    app.findings.detail_scroll.set(0);
    Cmd::Batch(vec![prefetch(app), ensure_detail(app)])
}

/// Runs `call` on a worker; its answer comes back as a [`Done`] of `kind`.
fn send(app: &mut App, kind: DoneKind, command: &'static str, call: Call) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        app.show_result(
            Role::Error,
            &format!(
                "{}: no engine is connected (no-engine) - fix: teapot proxy start",
                command.replace('.', " ")
            ),
        );
        return Cmd::None;
    };
    let inbox = Arc::clone(&app.findings.inbox);
    Cmd::task(move || {
        let done = load::run(&client, kind, command, &call);
        lock(&inbox).done.push(done);
        Msg::Action(ARRIVED)
    })
}

// ---- arrivals ---------------------------------------------------------------

/// [`ARRIVED`]: takes in everything the workers left.
pub fn arrived(app: &mut App) -> Cmd<Msg> {
    let (pages, details, done) = {
        let mut inbox = lock(&app.findings.inbox);
        (
            std::mem::take(&mut inbox.pages),
            std::mem::take(&mut inbox.details),
            std::mem::take(&mut inbox.done),
        )
    };
    let mut cmds = Vec::new();
    for page in pages {
        cmds.push(take_page(app, page));
    }
    for read in details {
        let v = &mut app.findings;
        v.detail_loading = None;
        v.detail = Some((read.id, read.result));
    }
    for d in done {
        cmds.push(take_done(app, d));
    }
    cmds.push(prefetch(app));
    cmds.push(ensure_detail(app));
    Cmd::Batch(cmds)
}

fn take_page(app: &mut App, page: load::SectionPage) -> Cmd<Msg> {
    let v = &mut app.findings;
    let section = &mut v.sections[page.severity];
    section.loading = false;
    if page.generation != v.generation {
        return read_section(app, page.severity, None);
    }
    section.read = true;
    match page.result {
        Ok(listed) => {
            section.problem = None;
            if !page.append {
                section.rows.clear();
            }
            let room = MAX_SECTION_ROWS.saturating_sub(section.rows.len());
            let mut rows = listed.rows;
            rows.truncate(room);
            section.rows.extend(rows);
            section.total = listed.total;
            section.groups = listed.groups;
            section.more = listed.more && section.rows.len() < MAX_SECTION_ROWS;
        }
        Err(why) => {
            section.problem = Some(why);
            section.more = false;
        }
    }
    v.relocate();
    Cmd::None
}

fn take_done(app: &mut App, done: Done) -> Cmd<Msg> {
    let Done {
        kind,
        command,
        call,
        result,
    } = done;
    // bn-e3up: a send refused for scope asks "Add <host> to scope and
    // send?"; yes asks again from the start (a confirmed verify becomes the
    // asking one), so the confirmation comes back before anything is sent.
    // The refusal shows below as before.
    if let Err(e) = &result {
        let retry = crate::overlays::scope::freeze(app, &call.command, &call.args)
            .filter(|_| crate::overlays::scope::proves_nothing_sent(e))
            .map(|args| {
                let kind = match &kind {
                    DoneKind::Verify(id) => DoneKind::VerifyAsk(*id),
                    other => other.clone(),
                };
                let again = Call::new(call.command, args);
                let run: crate::overlays::scope::RetryFn =
                    Box::new(move |app| send(app, kind, command, again));
                run
            });
        crate::overlays::scope::offer_retry(app, e, retry);
    }
    match (kind, result) {
        (DoneKind::VerifyAsk(id), Err(e)) if e.reason() == reason::CONFIRMATION_REQUIRED => {
            ask_verify(app, id, &e);
            Cmd::None
        }
        (_, Err(e)) => {
            app.show_result(Role::Error, &load::refusal(command, &e));
            Cmd::None
        }
        (DoneKind::Dismiss(id), Ok(envelope)) => {
            let line = teapot_api::registry::from_wire::<FindingDismissed>(envelope.value)
                .map_or_else(
                    |_| format!("findings dismiss {id}: done"),
                    |d| format!("finding #{}: {}", d.id, d.result),
                );
            app.show_result(Role::Success, &line);
            app.findings.detail = None;
            read_all(app)
        }
        (DoneKind::Fix(id) | DoneKind::Reopen(id), Ok(envelope)) => {
            let line = teapot_api::registry::from_wire::<FindingStateChanged>(envelope.value)
                .map_or_else(
                    |_| format!("{} {id}: done", command.replace('.', " ")),
                    |d| format!("finding #{}: {}", d.id, d.result),
                );
            app.show_result(Role::Success, &line);
            app.findings.detail = None;
            // The header's count follows at once, not at the next poll.
            Cmd::Batch(vec![
                crate::shell::findings_count::refresh_now(app),
                read_all(app),
            ])
        }
        (DoneKind::VerifyAsk(id) | DoneKind::Verify(id), Ok(envelope)) => {
            let word = draw::verify_word(&envelope.value);
            app.show_result(
                Role::Success,
                &format!("findings repro {id} --verify: {word}"),
            );
            // The verify state is part of the detail.
            app.findings.detail = None;
            ensure_detail(app)
        }
    }
}

// ---- actions ----------------------------------------------------------------

/// `5`: shows the Findings view (read at once the first time).
pub fn show(app: &mut App) -> Cmd<Msg> {
    app.focus_view(View::Findings);
    if app.findings.started {
        Cmd::None
    } else {
        read_all(app)
    }
}

/// `1` in the view: Flows.
pub fn show_flows(app: &mut App) -> Cmd<Msg> {
    app.focus_view(View::Flows);
    Cmd::None
}

/// `2` in the view: Scripts.
pub fn show_scripts(app: &mut App) -> Cmd<Msg> {
    crate::views::scripts::show(app)
}

/// `3` in the view: Sitemap.
pub fn show_sitemap(app: &mut App) -> Cmd<Msg> {
    crate::views::sitemap::show(app)
}

/// `4` in the view: Sessions.
pub fn show_sessions(app: &mut App) -> Cmd<Msg> {
    crate::views::sessions::show(app)
}

/// Ctrl-R: reads everything again.
pub fn reread(app: &mut App) -> Cmd<Msg> {
    app.findings.detail = None;
    Cmd::Batch(vec![read_all(app), ensure_detail(app)])
}

fn page_len(app: &App) -> isize {
    let v = &app.findings;
    let page = match v.focus {
        Focus::List => v.list_page.get(),
        Focus::Detail => v.detail_page.get(),
    };
    isize::try_from(page.max(1)).unwrap_or(1)
}

/// Moves by `delta` findings in the list, or flows in the detail pane.
fn navigate(app: &mut App, delta: isize) -> Cmd<Msg> {
    match app.findings.focus {
        Focus::List => {
            app.findings.step(delta);
            after_move(app)
        }
        Focus::Detail => {
            let n = app.findings.links().len();
            let v = &mut app.findings;
            v.link = v.link.saturating_add_signed(delta).min(n.saturating_sub(1));
            Cmd::None
        }
    }
}

/// `j`, Down.
pub fn down(app: &mut App) -> Cmd<Msg> {
    navigate(app, 1)
}

/// `k`, Up.
pub fn up(app: &mut App) -> Cmd<Msg> {
    navigate(app, -1)
}

/// `PageDown`: a page of findings, or a page of the detail pane.
pub fn page_down(app: &mut App) -> Cmd<Msg> {
    let page = page_len(app);
    if app.findings.focus == Focus::Detail {
        let v = &app.findings;
        v.detail_scroll.set(
            v.detail_scroll
                .get()
                .saturating_add(usize::try_from(page).unwrap_or(1)),
        );
        return Cmd::None;
    }
    navigate(app, page)
}

/// `PageUp`.
pub fn page_up(app: &mut App) -> Cmd<Msg> {
    let page = page_len(app);
    if app.findings.focus == Focus::Detail {
        let v = &app.findings;
        v.detail_scroll.set(
            v.detail_scroll
                .get()
                .saturating_sub(usize::try_from(page).unwrap_or(1)),
        );
        return Cmd::None;
    }
    navigate(app, -page)
}

/// Home, `g g`.
pub fn first(app: &mut App) -> Cmd<Msg> {
    navigate(app, isize::MIN / 2)
}

/// End, `G`.
pub fn last(app: &mut App) -> Cmd<Msg> {
    navigate(app, isize::MAX / 2)
}

/// Tab, Shift-Tab: the keys move between the list and the detail pane.
pub const fn switch_focus(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.findings;
    v.focus = match v.focus {
        Focus::List => Focus::Detail,
        Focus::Detail => Focus::List,
    };
    Cmd::None
}

/// Enter: see the module docs.
pub fn enter(app: &mut App) -> Cmd<Msg> {
    if app.findings.focus == Focus::List {
        app.findings.focus = Focus::Detail;
        return Cmd::None;
    }
    let links = app.findings.links();
    let Some(&id) = links.get(app.findings.link) else {
        app.show_result(
            Role::Warning,
            "This finding has no flow to open (the detail pane lists them)",
        );
        return Cmd::None;
    };
    open_flow(app, id)
}

/// Shows flow `id` in Flows: selected if the flow list holds it, else after
/// the filter is cleared.
fn open_flow(app: &mut App, id: u64) -> Cmd<Msg> {
    app.focus_view(View::Flows);
    if let Some(cmd) = crate::views::flows::select_flow(app, id) {
        return cmd;
    }
    if app.filter().applied().is_none_or(|a| a.text.is_empty()) {
        not_listed(app, id);
        return Cmd::None;
    }
    match crate::overlays::filter_bar::apply(app, "") {
        Ok(cmd) => {
            app.findings.pending_open = Some(id);
            cmd
        }
        Err(e) => {
            app.toast(Level::Error, &format!("filter: {e}"));
            Cmd::None
        }
    }
}

/// The finding the keys act on, or a word on the status line.
fn chosen(app: &mut App) -> Option<FindingListRow> {
    let row = app.findings.selected_row().cloned();
    if row.is_none() {
        app.show_result(Role::Warning, "There is no finding to act on");
    }
    row
}

/// `d`: asks for a reason, then `findings dismiss`.
pub fn dismiss(app: &mut App) -> Cmd<Msg> {
    let Some(row) = chosen(app) else {
        return Cmd::None;
    };
    if row.state == "dismissed" {
        app.show_result(
            Role::Muted,
            &format!("finding #{} is already dismissed", row.id),
        );
        return Cmd::None;
    }
    let what = format!(
        "#{} {} {} {}{}",
        row.id, row.check, row.method, row.host, row.path
    );
    let note = (row.findings > 1).then(|| {
        format!(
            "The other {} findings of its group stay open; dismiss each in turn.",
            row.findings - 1
        )
    });
    app.open(dialog::ReasonDialog::new(
        dialog::Purpose::Dismiss,
        row.id,
        what,
        note,
        Arc::clone(&app.findings.inbox),
    ));
    Cmd::None
}

/// What the prompt of `f` and `o` says about the finding.
fn what_of(row: &FindingListRow) -> String {
    format!(
        "#{} {} {} {}{} ({})",
        row.id, row.check, row.method, row.host, row.path, row.state
    )
}

/// `f`: asks for a reason, then `findings fix`. A dismissed finding is not
/// held back here: the engine refuses it and its refusal is shown.
pub fn fix(app: &mut App) -> Cmd<Msg> {
    let Some(row) = chosen(app) else {
        return Cmd::None;
    };
    app.open(dialog::ReasonDialog::new(
        dialog::Purpose::Fix,
        row.id,
        what_of(&row),
        None,
        Arc::clone(&app.findings.inbox),
    ));
    Cmd::None
}

/// `o`: asks for a reason, then `findings reopen`.
pub fn reopen(app: &mut App) -> Cmd<Msg> {
    let Some(row) = chosen(app) else {
        return Cmd::None;
    };
    if row.state == "open" {
        app.show_result(Role::Muted, &format!("finding #{} is already open", row.id));
        return Cmd::None;
    }
    app.open(dialog::ReasonDialog::new(
        dialog::Purpose::Reopen,
        row.id,
        what_of(&row),
        None,
        Arc::clone(&app.findings.inbox),
    ));
    Cmd::None
}

/// The fix prompt's Enter: `findings fix` with the reason.
pub fn fix_chosen(app: &mut App) -> Cmd<Msg> {
    state_chosen(app, DoneKind::Fix, "findings.fix", "marking fixed")
}

/// The reopen prompt's Enter: `findings reopen` with the reason.
pub fn reopen_chosen(app: &mut App) -> Cmd<Msg> {
    state_chosen(app, DoneKind::Reopen, "findings.reopen", "opening again")
}

fn state_chosen(
    app: &mut App,
    kind: fn(i64) -> DoneKind,
    command: &'static str,
    doing: &str,
) -> Cmd<Msg> {
    let Some((id, reason)) = lock(&app.findings.inbox).reason.take() else {
        return Cmd::None;
    };
    app.show_result(
        Role::Muted,
        &format!("{} {id}: {doing}…", command.replace('.', " ")),
    );
    send(
        app,
        kind(id),
        command,
        Call::new(command, load::dismiss_args(id, &reason)),
    )
}

/// The prompt's Enter: `findings dismiss` with the reason.
pub fn dismiss_chosen(app: &mut App) -> Cmd<Msg> {
    let Some((id, reason)) = lock(&app.findings.inbox).reason.take() else {
        return Cmd::None;
    };
    app.show_result(Role::Muted, &format!("findings dismiss {id}: dismissing…"));
    send(
        app,
        DoneKind::Dismiss(id),
        "findings.dismiss",
        Call::new("findings.dismiss", load::dismiss_args(id, &reason)),
    )
}

/// `v`: `findings repro --verify` on the selected finding. Sent without the
/// person's yes: a request that is not GET or HEAD makes the registry ask
/// (level 2), and the answer is the confirm.
pub fn verify(app: &mut App) -> Cmd<Msg> {
    let Some(row) = chosen(app) else {
        return Cmd::None;
    };
    app.show_result(
        Role::Muted,
        &format!("findings repro {} --verify: sending one request…", row.id),
    );
    send(
        app,
        DoneKind::VerifyAsk(row.id),
        "findings.repro",
        Call::new("findings.repro", load::verify_args(row.id)),
    )
}

fn ask_verify(app: &mut App, id: i64, error: &CommandError) {
    let detail = error
        .advice()
        .iter()
        .find(|a| a.kind == WILL_DO)
        .map_or_else(|| error.message().to_owned(), |a| a.message.clone());
    let question = draw::verify_question(id, &detail);
    // The prompt owns what its yes sends (bn-e3up).
    app.confirm_then(
        "Verify finding",
        question,
        ("Send it", "Cancel"),
        move |app| {
            app.show_result(
                Role::Muted,
                &format!("findings repro {id} --verify: sending one request…"),
            );
            send(
                app,
                DoneKind::Verify(id),
                "findings.repro",
                Call::new("findings.repro", load::verify_args(id)).confirmed(),
            )
        },
    );
}

/// `x`: the `:` line with `findings export ` typed, so its format, filters
/// and file can be added (the palette lists the command too).
pub fn export(app: &mut App) -> Cmd<Msg> {
    crate::overlays::command_line::open_with(app, "findings export ")
}

/// `s`: the next state shown.
pub fn cycle_state(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.findings;
    v.state = v.state.next();
    v.reset();
    app.show_result(
        Role::Muted,
        &format!("findings: showing {}", app.findings.state.as_str()),
    );
    read_all(app)
}

/// `u`: one row per finding, or grouped again.
pub fn toggle_grouped(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.findings;
    v.ungrouped = !v.ungrouped;
    v.reset();
    read_all(app)
}
