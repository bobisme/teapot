//! The Leads view (plan 4, 9.6, 10.1) and the lead marker of the flow table.
//!
//! The open leads of the project, ranked as `leads list` ranks them (best
//! first: the view never sorts), each with its rule, endpoint, weight and
//! follow-up, and a detail pane beside (or under) the list. The view is a
//! client of the engine like every other: each read and each action is one
//! registry command through the command client, run on a worker (`leads
//! list`, `leads show`, `leads dismiss`). It never reads the store, and it
//! has no way to ask for a value: `leads show` is always sent without
//! `--values`, so a masked value is drawn masked.
//!
//! # The list
//!
//! One row per lead, [`PAGE`] rows at a time: the next page is asked when the
//! selection comes within [`PREFETCH`] rows of the end of what is held, and
//! at most [`MAX_ROWS`] rows are held. Only the rows on screen are built when
//! drawing ([`LeadsView::rows_built`]). By default the open leads are listed;
//! `s` cycles open, dismissed, promoted and all, `t` cycles any, untested and
//! tested. The selection is tracked by lead id, so a re-read keeps it.
//!
//! # Keys
//!
//! - Enter puts the selected lead's follow-up on the `:` command line for the
//!   person to run or edit. **It never runs it.** A follow-up that is not a
//!   `teapot ...` line, or holds a control, bidirectional or invisible
//!   character, is not put on the line: `leads show ID` is, as the CLI's own
//!   `Next:` line does.
//! - `d` asks what to hide (this lead, its rule on its endpoint, or its rule
//!   everywhere) and why, then runs `leads dismiss` (reversible, so no
//!   confirmation).
//! - `o` shows the lead's first flow in Flows; `s`, `t`, Ctrl-R as above.
//!
//! # The marker
//!
//! A flow an open lead was raised on is drawn with `◆` in the flow table's
//! marker column. The flow rows carry that (`has_lead`, as `flows list`
//! and `flows tail` made them: bn-2nmj), so this view asks for nothing for
//! it: a session that never opens the view makes no `leads` call at all.
//! A mark that changes after its row was drawn (a lead raised, dismissed or
//! promoted) arrives as a `lead` item of `flows tail`, which the row store
//! applies to the row it holds: the engine pushes it when the change is
//! committed, so a dismissal here clears its marks as soon as the engine
//! has dismissed.
//!
//! # Hostile text
//!
//! Titles, rules, hosts, paths, point names, follow-ups, details and reasons
//! come from rules and targets. Every one is drawn through the grid
//! adapter's fitter (`render_backend::grid::fit`): control, bidirectional and
//! invisible characters shown as escapes, cut with `…`. Long texts are read
//! from at most [`MAX_TEXT_CHARS`] characters and shown in at most
//! [`MAX_TEXT_LINES`] lines.
//!
//! Owner: bn-26xc (M5, notes/m5-layout.md).

mod dialog;
mod draw;
mod load;

use std::cell::Cell;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use teapot_api::commands::leads::{LeadDetail, LeadListRow};

pub use self::dialog::NAME as DIALOG;
use self::load::{Done, DoneKind, Inbox, Rules};
pub use self::load::{RulesKind, Scope};
use crate::app::actions::{ActionGroup, ActionId};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::hit::wheel_over_any;
use crate::render_backend::{Cmd, Mouse, MouseButton, MouseKind, Role};
use crate::shell::toasts::Level;
use crate::views::View;

/// The action that shows the view.
pub const SHOW: ActionId = "leads-view.show";
/// The action that takes in what a worker read or ran.
pub const ARRIVED: ActionId = "leads-view.arrived";
/// The prompt's Enter: dismiss with the scope and reason it took.
pub const DISMISS_CHOSEN: ActionId = "leads-view.dismiss-chosen";

/// The view's movement keys: one footer hint and one help row.
pub const MOVE: ActionGroup = ActionGroup {
    chord: "↑↓",
    hint: "move",
    help: "Move: j/k or Up/Down, PageUp/PageDown, Home/End (g g, G)",
};

/// Hit target of the list's area (the wheel).
pub const LIST_PANE: &str = "leads.list";
/// Hit target of a list line; the index is the line.
pub const LIST_ROW: &str = "leads.row";

/// Rows of one `leads list` page.
pub const PAGE: u32 = 100;
/// The next page is asked when the selection is this close to the end.
pub const PREFETCH: usize = 10;
/// Most rows held, every page together.
pub const MAX_ROWS: usize = 2_000;
/// Most flows listed in the detail pane.
pub const MAX_LINKS: usize = 32;
/// Characters read from one long text.
pub const MAX_TEXT_CHARS: usize = 8_192;
/// Lines one long text takes in the detail pane.
pub const MAX_TEXT_LINES: usize = 40;
/// Longest follow-up put on the `:` line, in characters.
pub const MAX_FOLLOW_UP: usize = 1_000;
/// How often the list is read again while it is shown, on the TUI's tick.
pub const REFRESH: Duration = Duration::from_secs(10);
/// How often the list is read again while the last answer said the lead
/// rules were still running (`lead-rules-running`).
pub const REFRESH_BEHIND: Duration = Duration::from_secs(1);
/// How long the fast re-read goes on while the answers keep saying the rules
/// are behind; after it the normal [`REFRESH`] applies and the message stays.
pub const BEHIND_BOUND: Duration = Duration::from_secs(30);

/// Which leads the view lists (`leads list --state`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StateFilter {
    /// Open leads (the default).
    #[default]
    Open,
    /// Dismissed leads.
    Dismissed,
    /// Promoted leads.
    Promoted,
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
            Self::Promoted => "promoted",
            Self::All => "all",
        }
    }

    const fn next(self) -> Self {
        match self {
            Self::Open => Self::Dismissed,
            Self::Dismissed => Self::Promoted,
            Self::Promoted => Self::All,
            Self::All => Self::Open,
        }
    }
}

/// Whether the view lists leads by their endpoint having been tested.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TestedFilter {
    /// Both (the default).
    #[default]
    Any,
    /// `--untested`.
    Untested,
    /// `--tested`.
    Tested,
}

impl TestedFilter {
    /// The filter in words.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "tested or not",
            Self::Untested => "untested",
            Self::Tested => "tested",
        }
    }

    const fn next(self) -> Self {
        match self {
            Self::Any => Self::Untested,
            Self::Untested => Self::Tested,
            Self::Tested => Self::Any,
        }
    }
}

/// One line of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListLine {
    /// A lead (the row's index).
    Row(usize),
    /// More rows exist than are held, or are being read.
    More,
    /// The rows could not be read.
    Problem,
}

/// The Leads view. See the module docs.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the list's read states are independent flags, as in the Findings view's per-section state"
)]
pub struct LeadsView {
    read: bool,
    loading: bool,
    problem: Option<String>,
    rows: Vec<LeadListRow>,
    more: bool,
    state: StateFilter,
    tested: TestedFilter,
    /// Bumped by every fresh read; a page of an older read is dropped.
    generation: u64,
    started: bool,
    /// `leads list` calls sent by the view.
    asked: u64,
    /// `leads show` calls sent by the view.
    shown_asked: u64,
    selected: usize,
    /// The lead the selection is on, so a re-read keeps it.
    selected_id: Option<i64>,
    /// The person has moved: a re-read keeps their place.
    moved: bool,
    detail: Option<(i64, Result<LeadDetail, String>)>,
    detail_loading: Option<i64>,
    detail_scroll: Cell<usize>,
    detail_page: Cell<usize>,
    list_offset: Cell<usize>,
    list_page: Cell<usize>,
    built: Cell<usize>,
    inbox: Arc<Mutex<Inbox>>,
    /// A flow `o` asked Flows to show, once its filter lands.
    pending_open: Option<u64>,
    wait: Duration,
    refresh: Duration,
    /// What the last first-page answer said about the lead rules.
    rules: Option<Rules>,
    /// Tick time the answers have said "running" without a break.
    behind_for: Duration,
    refresh_behind: Duration,
    behind_bound: Duration,
}

impl Default for LeadsView {
    fn default() -> Self {
        Self {
            read: false,
            loading: false,
            problem: None,
            rows: Vec::new(),
            more: false,
            state: StateFilter::Open,
            tested: TestedFilter::Any,
            generation: 0,
            started: false,
            asked: 0,
            shown_asked: 0,
            selected: 0,
            selected_id: None,
            moved: false,
            detail: None,
            detail_loading: None,
            detail_scroll: Cell::new(0),
            detail_page: Cell::new(1),
            list_offset: Cell::new(0),
            list_page: Cell::new(1),
            built: Cell::new(0),
            inbox: Arc::default(),
            pending_open: None,
            wait: Duration::ZERO,
            refresh: REFRESH,
            rules: None,
            behind_for: Duration::ZERO,
            refresh_behind: REFRESH_BEHIND,
            behind_bound: BEHIND_BOUND,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl LeadsView {
    // --- what tests and other bones read ---------------------------------

    /// The state shown.
    #[must_use]
    pub const fn state_filter(&self) -> StateFilter {
        self.state
    }

    /// The tested filter.
    #[must_use]
    pub const fn tested_filter(&self) -> TestedFilter {
        self.tested
    }

    /// Rows held.
    #[must_use]
    pub const fn rows_held(&self) -> usize {
        self.rows.len()
    }

    /// The ids of the rows held, in the order `leads list` gave them.
    #[must_use]
    pub fn ids(&self) -> Vec<i64> {
        self.rows.iter().map(|r| r.id).collect()
    }

    /// Rows the last draw built: never more than fitted on screen.
    #[must_use]
    pub const fn rows_built(&self) -> usize {
        self.built.get()
    }

    /// `leads list` calls the view sent so far.
    #[must_use]
    pub const fn list_calls(&self) -> u64 {
        self.asked
    }

    /// `leads show` calls the view sent so far.
    #[must_use]
    pub const fn show_calls(&self) -> u64 {
        self.shown_asked
    }

    /// The id of the selected lead.
    #[must_use]
    pub fn selected_id(&self) -> Option<i64> {
        self.selected_row().map(|r| r.id)
    }

    /// The lead the detail pane shows, once read.
    #[must_use]
    pub fn detail(&self) -> Option<&LeadDetail> {
        let id = self.selected_id()?;
        match &self.detail {
            Some((d, Ok(detail))) if *d == id => Some(detail),
            _ => None,
        }
    }

    /// Sets the period of the periodic re-read (default [`REFRESH`]); for
    /// tests.
    pub const fn set_refresh(&mut self, list: Duration) {
        self.refresh = list;
    }

    /// Sets the fast re-read's period and how long it goes on; for tests.
    pub const fn set_behind(&mut self, every: Duration, bound: Duration) {
        self.refresh_behind = every;
        self.behind_bound = bound;
    }

    /// What the last answer said about the lead rules, if anything:
    /// whether they are still running, and the advice's message.
    #[must_use]
    pub fn rules_note(&self) -> Option<(RulesKind, &str)> {
        self.rules.as_ref().map(|r| (r.kind, r.message.as_str()))
    }

    /// The period of the next re-read: fast while the rules are running and
    /// the fast re-read has not run its bound, else the normal one.
    fn period(&self) -> Duration {
        let fast = self
            .rules
            .as_ref()
            .is_some_and(|r| r.kind == RulesKind::Running)
            && self.behind_for < self.behind_bound;
        if fast {
            self.refresh_behind.min(self.refresh)
        } else {
            self.refresh
        }
    }

    // --- lines ---------------------------------------------------------------

    /// Lines the list has.
    #[must_use]
    pub fn line_count(&self) -> usize {
        // A read that failed with nothing held is worded once, in full, by
        // the empty state, not as a one-line row.
        self.rows.len() + usize::from(self.more || self.has_problem_row())
    }

    const fn has_problem_row(&self) -> bool {
        self.problem.is_some() && !self.rows.is_empty()
    }

    /// Line `at` of the list.
    #[must_use]
    pub const fn line_at(&self, at: usize) -> Option<ListLine> {
        let rows = self.rows.len();
        if at < rows {
            Some(ListLine::Row(at))
        } else if at == rows && self.has_problem_row() {
            Some(ListLine::Problem)
        } else if at == rows && self.more {
            Some(ListLine::More)
        } else {
            None
        }
    }

    fn selected_row(&self) -> Option<&LeadListRow> {
        self.rows.get(self.selected)
    }

    /// Moves the selection by `delta` leads.
    fn step(&mut self, delta: isize) {
        if self.rows.is_empty() {
            return;
        }
        self.selected = self
            .selected
            .saturating_add_signed(delta)
            .min(self.rows.len() - 1);
        self.moved = true;
        self.selected_id = self.selected_row().map(|r| r.id);
    }

    /// After rows changed: the selection stays on the same lead when the
    /// person has moved, else it is the first.
    fn relocate(&mut self) {
        if self.moved
            && let Some(id) = self.selected_id
            && let Some(i) = self.rows.iter().position(|r| r.id == id)
        {
            self.selected = i;
            return;
        }
        if self.moved {
            self.selected = self.selected.min(self.rows.len().saturating_sub(1));
            self.selected_id = self.selected_row().map(|r| r.id);
            return;
        }
        self.selected = 0;
        self.selected_id = None;
    }

    /// Paged past the first page: a re-read would lose it.
    fn paged_deep(&self) -> bool {
        self.rows.len() > usize::try_from(PAGE).unwrap_or(usize::MAX)
    }

    fn reset(&mut self) {
        self.rows.clear();
        self.more = false;
        self.problem = None;
        self.read = false;
        self.selected = 0;
        self.selected_id = None;
        self.moved = false;
        self.detail = None;
        self.rules = None;
        self.behind_for = Duration::ZERO;
        self.detail_scroll.set(0);
        self.list_offset.set(0);
    }
}

// ---- the app's slots --------------------------------------------------------

impl App {
    /// The Leads view.
    #[must_use]
    pub const fn leads(&self) -> &LeadsView {
        &self.leads
    }

    /// The Leads view, to change it (tests set the re-read's period).
    pub const fn leads_mut(&mut self) -> &mut LeadsView {
        &mut self.leads
    }
}

/// The tick: the first read when the view is shown, then a re-read every
/// [`REFRESH`] of tick time while it is shown and the person has not paged
/// deep. In any other view it does nothing: no `leads` call is made.
pub(crate) fn on_tick(app: &mut App, dt: Duration) -> Cmd<Msg> {
    if app.shell().view() != View::Leads {
        return Cmd::None;
    }
    if !app.leads.started {
        return read_all(app);
    }
    let v = &mut app.leads;
    v.wait = v.wait.saturating_add(dt);
    if v.rules
        .as_ref()
        .is_some_and(|r| r.kind == RulesKind::Running)
    {
        v.behind_for = v.behind_for.saturating_add(dt);
    }
    if v.wait >= v.period() && !v.loading && !v.paged_deep() {
        return read_all(app);
    }
    Cmd::None
}

/// The Dirty slot: a flow `o` asked for is selected once the cleared filter
/// has landed.
pub(crate) fn on_dirty(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.leads.pending_open else {
        return Cmd::None;
    };
    if let Some(cmd) = crate::views::flows::select_flow(app, id) {
        app.leads.pending_open = None;
        return cmd;
    }
    if app.filter().applied().is_some_and(|a| a.text.is_empty()) {
        app.leads.pending_open = None;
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
        let v = &mut app.leads;
        if hit.index < v.rows.len() {
            v.selected = hit.index;
            v.moved = true;
            v.selected_id = v.selected_row().map(|r| r.id);
            return after_move(app);
        }
        return Cmd::None;
    }
    if let Some(wheel) = wheel_over_any(mouse, &[LIST_PANE, LIST_ROW]) {
        app.leads.step(wheel.rows());
        return after_move(app);
    }
    Cmd::None
}

// ---- reading ----------------------------------------------------------------

/// Reads the first page again.
fn read_all(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.leads;
    v.started = true;
    v.wait = Duration::ZERO;
    let Some(client) = app.client.clone() else {
        let v = &mut app.leads;
        v.read = true;
        v.loading = false;
        v.problem = Some("no engine is connected".to_owned());
        return Cmd::None;
    };
    let v = &mut app.leads;
    v.generation += 1;
    read_page(v, &client, None)
}

/// One read of the list runs at a time (bn-qf6gq): with one in flight nothing
/// is asked, and its page, of an older generation by then, asks again
/// ([`take_page`]).
fn read_page(
    v: &mut LeadsView,
    client: &crate::app::client::SharedClient,
    after: Option<i64>,
) -> Cmd<Msg> {
    if v.loading {
        return Cmd::None;
    }
    v.loading = true;
    v.asked += 1;
    let generation = v.generation;
    let (state, tested) = (v.state, v.tested);
    let inbox = Arc::clone(&v.inbox);
    let client = client.clone();
    Cmd::task(move || {
        let result = load::read_page(&client, state, tested, after);
        lock(&inbox).pages.push(load::Page {
            generation,
            append: after.is_some(),
            result,
        });
        Msg::Action(ARRIVED)
    })
}

/// Asks the next page when the selection nears the end of what is held.
fn prefetch(app: &mut App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.leads;
    let near = v.selected.saturating_add(PREFETCH) >= v.rows.len();
    if !near || !v.more || v.loading || v.rows.len() >= MAX_ROWS {
        return Cmd::None;
    }
    let Some(after) = v.rows.last().map(|r| r.id) else {
        return Cmd::None;
    };
    read_page(v, &client, Some(after))
}

/// Reads the selected lead's detail unless it is held or being read.
fn ensure_detail(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.leads.selected_id() else {
        return Cmd::None;
    };
    let v = &mut app.leads;
    if v.detail_loading.is_some() || v.detail.as_ref().is_some_and(|(d, _)| *d == id) {
        return Cmd::None;
    }
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.leads;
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
    app.leads.detail_scroll.set(0);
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
    let inbox = Arc::clone(&app.leads.inbox);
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
        let mut inbox = lock(&app.leads.inbox);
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
        let v = &mut app.leads;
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

fn take_page(app: &mut App, page: load::Page) -> Cmd<Msg> {
    let v = &mut app.leads;
    v.loading = false;
    if page.generation != v.generation {
        return read_all(app);
    }
    v.read = true;
    match page.result {
        Ok((listed, rules)) => {
            v.problem = None;
            if !page.append {
                v.rows.clear();
                // A later page says nothing new about the rules.
                if rules.as_ref().map(|r| r.kind) != Some(RulesKind::Running) {
                    v.behind_for = Duration::ZERO;
                }
                v.rules = rules;
            }
            let room = MAX_ROWS.saturating_sub(v.rows.len());
            let mut rows = listed.rows;
            rows.truncate(room);
            v.rows.extend(rows);
            v.more = listed.more && v.rows.len() < MAX_ROWS;
        }
        Err(why) => {
            v.problem = Some(why);
            v.rules = None;
            v.more = false;
        }
    }
    v.relocate();
    Cmd::None
}

fn take_done(app: &mut App, done: Done) -> Cmd<Msg> {
    let Done {
        kind,
        command,
        result,
    } = done;
    match (kind, result) {
        (_, Err(e)) => {
            app.show_result(Role::Error, &load::refusal(command, &e));
            Cmd::None
        }
        (DoneKind::Dismiss(id), Ok(envelope)) => {
            app.show_result(Role::Success, &load::dismissed_line(id, envelope.value));
            app.leads.detail = None;
            // The marks of the dismissed leads leave through the flow
            // stream (a `lead` item): nothing to ask here.
            read_all(app)
        }
    }
}

// ---- actions ----------------------------------------------------------------

/// `6`: shows the Leads view (read at once the first time).
pub fn show(app: &mut App) -> Cmd<Msg> {
    app.focus_view(View::Leads);
    if app.leads.started {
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

/// `5` in the view: Findings.
pub fn show_findings(app: &mut App) -> Cmd<Msg> {
    crate::views::findings::show(app)
}

/// Ctrl-R: reads everything again.
pub fn reread(app: &mut App) -> Cmd<Msg> {
    app.leads.detail = None;
    Cmd::Batch(vec![read_all(app), ensure_detail(app)])
}

fn page_len(app: &App) -> isize {
    isize::try_from(app.leads.list_page.get().max(1)).unwrap_or(1)
}

fn navigate(app: &mut App, delta: isize) -> Cmd<Msg> {
    app.leads.step(delta);
    after_move(app)
}

/// `j`, Down.
pub fn down(app: &mut App) -> Cmd<Msg> {
    navigate(app, 1)
}

/// `k`, Up.
pub fn up(app: &mut App) -> Cmd<Msg> {
    navigate(app, -1)
}

/// `PageDown`.
pub fn page_down(app: &mut App) -> Cmd<Msg> {
    let page = page_len(app);
    navigate(app, page)
}

/// `PageUp`.
pub fn page_up(app: &mut App) -> Cmd<Msg> {
    let page = page_len(app);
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

/// Whether `c` could change what a terminal shows or what a line means:
/// controls, bidirectional controls and invisible characters.
const fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        )
}

/// The text to put on the `:` line for a follow-up: the command without its
/// leading `teapot `, or the reason it is not put there.
///
/// # Errors
///
/// A follow-up that is not a `teapot ...` line, is longer than
/// [`MAX_FOLLOW_UP`] characters, or holds a character that [`unsafe_char`]
/// names.
pub fn line_for(follow_up: &str) -> Result<String, String> {
    if follow_up.chars().any(unsafe_char) {
        return Err("its follow-up holds a control or invisible character".to_owned());
    }
    // cap: characters of input, not columns
    if follow_up.chars().count() > MAX_FOLLOW_UP {
        return Err("its follow-up is too long to put on the line".to_owned());
    }
    follow_up
        .trim()
        .strip_prefix("teapot ")
        .map(|rest| rest.trim_start().to_owned())
        .filter(|rest| !rest.is_empty())
        .ok_or_else(|| "its follow-up is not a teapot command".to_owned())
}

/// Enter: puts the follow-up of the selected lead on the `:` line. The
/// person runs it (Enter on the line) or edits it; the view never does.
pub fn enter(app: &mut App) -> Cmd<Msg> {
    let Some(row) = chosen(app) else {
        return Cmd::None;
    };
    let Some(follow_up) = row.follow_up.as_deref().filter(|f| !f.trim().is_empty()) else {
        app.show_result(
            Role::Warning,
            &format!(
                "Lead #{} has no follow-up command; its page is teapot leads show {}",
                row.id, row.id
            ),
        );
        return crate::overlays::command_line::open_with(app, &format!("leads show {}", row.id));
    };
    match line_for(follow_up) {
        Ok(line) => crate::overlays::command_line::open_with(app, &line),
        Err(why) => {
            app.show_result(
                Role::Warning,
                &format!(
                    "Lead #{}: {why}; its page is on the line instead (teapot leads show {})",
                    row.id, row.id
                ),
            );
            crate::overlays::command_line::open_with(app, &format!("leads show {}", row.id))
        }
    }
}

/// `o`: shows the selected lead's first flow in Flows: selected if the flow
/// list holds it, else after the filter is cleared.
pub fn open_first_flow(app: &mut App) -> Cmd<Msg> {
    let Some(row) = chosen(app) else {
        return Cmd::None;
    };
    let Some(&id) = app
        .leads
        .detail()
        .filter(|d| d.id == row.id)
        .and_then(|d| d.flows.first())
    else {
        app.show_result(
            Role::Warning,
            &format!(
                "Lead #{}: no flow is known yet (the detail pane lists them)",
                row.id
            ),
        );
        return Cmd::None;
    };
    open_flow(app, id)
}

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
            app.leads.pending_open = Some(id);
            cmd
        }
        Err(e) => {
            app.toast(Level::Error, &format!("filter: {e}"));
            Cmd::None
        }
    }
}

/// The lead the keys act on, or a word on the status line.
fn chosen(app: &mut App) -> Option<LeadListRow> {
    let row = app.leads.selected_row().cloned();
    if row.is_none() {
        app.show_result(Role::Warning, "There is no lead to act on");
    }
    row
}

/// `d`: asks what to hide and why, then `leads dismiss`.
pub fn dismiss(app: &mut App) -> Cmd<Msg> {
    let Some(row) = chosen(app) else {
        return Cmd::None;
    };
    if row.state == "dismissed" {
        app.show_result(
            Role::Muted,
            &format!("lead #{} is already dismissed", row.id),
        );
        return Cmd::None;
    }
    let what = format!(
        "#{} {} {} {}{}",
        row.id, row.rule, row.method, row.host, row.path
    );
    let endpoint = format!("{} {}{}", row.method, row.host, row.path);
    app.open(dialog::DismissDialog::new(
        row.id,
        what,
        row.rule,
        endpoint,
        Arc::clone(&app.leads.inbox),
    ));
    Cmd::None
}

/// The prompt's Enter: `leads dismiss` with the scope and reason.
pub fn dismiss_chosen(app: &mut App) -> Cmd<Msg> {
    let Some(d) = lock(&app.leads.inbox).dismissal.take() else {
        return Cmd::None;
    };
    app.show_result(
        Role::Muted,
        &format!(
            "leads dismiss {} --scope {}: dismissing…",
            d.id,
            d.scope.as_str()
        ),
    );
    send(
        app,
        DoneKind::Dismiss(d.id),
        "leads.dismiss",
        Call::new("leads.dismiss", load::dismiss_args(&d)),
    )
}

/// `s`: the next state shown.
pub fn cycle_state(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.leads;
    v.state = v.state.next();
    v.reset();
    app.show_result(
        Role::Muted,
        &format!("leads: showing {}", app.leads.state.as_str()),
    );
    read_all(app)
}

/// `t`: the next tested filter.
pub fn cycle_tested(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.leads;
    v.tested = v.tested.next();
    v.reset();
    app.show_result(
        Role::Muted,
        &format!("leads: showing leads {}", app.leads.tested.as_str()),
    );
    read_all(app)
}
