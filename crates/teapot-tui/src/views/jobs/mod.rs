//! The Jobs view (plan 4, 10.1, 10.2): every job the engine ran or runs, with
//! the progress and the result of each kind beside the list, and the one
//! action that changes anything: stopping a running job.
//!
//! The view is a client of the engine like every other: each read and the
//! stop is one registry command through the command client, run on a worker
//! (`jobs list`, `crawl status`, `scan status`, `fuzz status`, `fuzz results`,
//! `jobs stop`). It never reads the store, never starts a job, and has no way
//! to ask for a value: fuzz payloads and extracted values are drawn as the
//! command returned them (cut and masked by the engine). The header's
//! `jobs: N` (and `B`) now open this view; the header keeps its own count.
//!
//! # The list
//!
//! One row per job, newest first as `jobs list` gives them: id, kind, state,
//! the request budget used (a bar and `sent/max`), refused, blocked, errors
//! and elapsed. [`PAGE`] rows at a time; the next page is asked (`--before`)
//! when the selection comes within [`PREFETCH`] rows of the end, and at most
//! [`MAX_ROWS`] rows are held. Only the rows on screen are built
//! ([`JobsView::rows_built`]). The selection is tracked by job id, so a
//! re-read keeps it. `f` shows every job or only the running ones.
//!
//! # The detail, by kind
//!
//! - **crawl**: `crawl status` of the job: pages, failed, blocked, frontier,
//!   shapes, refused by reason, hosts stopped on.
//! - **scan**: `scan status` of the job: stage, endpoints done and how far
//!   each got, work run and skipped, the probe stage, the findings so far by
//!   severity, the points skipped for their method and the command that
//!   includes them (drawn, never run).
//! - **fuzz**: `fuzz status` for the summary and a result grid: one row per
//!   request (payload, status, length, time, similarity, diff, outcome,
//!   extracted values, flow), rows the match rule held on drawn in the warning
//!   role and marked. The grid is **virtualised and paged by the command**:
//!   the total comes from `fuzz results`, one window of [`WINDOW`] rows around
//!   the selection is held (`--offset`/`--limit`), and a row outside it is
//!   drawn as a placeholder until its window arrives. Sorting is the
//!   command's (`s` sorts by the selected column, again flips it; the view
//!   never sorts a page), `m` shows the matched rows only. A running job's
//!   grid appends rows as they land, and follows the tail when the selection
//!   is on the last row of an ascending `seq` order.
//! - **race**: a cell-selectable grid of the grouped answers (count, state,
//!   status, length and success), with a row per flow so each can be opened.
//!   A group without a flow still gets a row. At most [`MAX_RACE_ROWS`] rows
//!   are drawn. The summary scrolls with `[` and `]` or the mouse wheel,
//!   independently of the grid. This is the reply of a `flows race` this
//!   session ran (the last [`MAX_RACES`]). Any other race job reads its
//!   stored result with `jobs show` and draws it as text (counts, release
//!   span, outcome groups), also when it has no finding; a field an older
//!   record lacks reads "not recorded", never zero.
//! - anything else (authz compare, macro runs): the row's numbers.
//!
//! # Calls
//!
//! Nothing is read while another view is open. While the Jobs view is open,
//! every [`REFRESH`] of tick time: one `jobs list` (the first page, unless the
//! person has paged deep), and, only for the selected job while it runs, its
//! status command (one) and, for a fuzz job, one `fuzz results` window: at
//! most three calls. An ended job's detail is read once (again if the list
//! shows it ended since). A move of the selection asks what it lacks.
//!
//! # Stop
//!
//! `x` on a running job asks first, in a dialog that names the job and says
//! what stopping does; only the person's yes sends `jobs stop` for that one
//! job. Nothing else in the view sends anything.
//!
//! # Hostile text
//!
//! Kinds, reasons, hosts, paths, payloads and extracted values come from a
//! target or the store: every one is drawn through the grid adapter's fitter
//! (control, bidirectional and invisible characters shown as escapes, cut with
//! `…`), read from a bounded number of characters, and a held fuzz row is cut
//! to [`MAX_CELL_CHARS`] characters per value.
//!
//! Owner: bn-20dy (M5, notes/m5-layout.md).

mod dialog;
mod draw;
mod load;

use std::cell::Cell;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use teapot_api::commands::flows_race::FlowRaced;
use teapot_api::commands::fuzz::{FuzzRow, FuzzSort};
use teapot_api::commands::jobs::JobListed;

use self::load::{Detail, Done, DoneKind, Inbox, Query};
use crate::app::actions::{ActionGroup, ActionId, CommandDone};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::grid::{Grid, GridPos};
use crate::render_backend::hit::wheel_over_any;
use crate::render_backend::{Cmd, Confirm, Mouse, MouseButton, MouseKind, Role};
use crate::shell::toasts::Level;
use crate::views::View;

/// The action that shows the view.
pub const SHOW: ActionId = "jobs-view.show";
/// The action that takes in what a worker read or ran.
pub const ARRIVED: ActionId = "jobs-view.arrived";
/// The yes of the stop dialog.
pub const STOP_CONFIRMED: ActionId = "jobs-view.stop-confirmed";

/// The view's movement keys: one footer hint and one help row.
pub const MOVE: ActionGroup = ActionGroup {
    chord: "↑↓",
    hint: "move",
    help: "Move: j/k or Up/Down, PageUp/PageDown, Home/End (g g, G); h/l or Left/Right across \
           the result grid's columns; [ and ] scroll a race summary",
};

/// Hit target of the list's area (the wheel).
pub const LIST_PANE: &str = "jobs.list";
/// Hit target of a list line; the index is the line.
pub const LIST_ROW: &str = "jobs.row";
/// Hit target of the result grid's area (the wheel).
pub const GRID_PANE: &str = "jobs.grid";
/// Hit target of a result cell (`row * columns + column`).
pub const GRID_CELL: &str = "jobs.cell";
/// Scrollable race summary above the result grid.
pub const RACE_SUMMARY: &str = "jobs.race-summary";

/// Rows of one `jobs list` page.
pub const PAGE: u32 = 100;
/// The next page is asked when the selection is this close to the end.
pub const PREFETCH: usize = 10;
/// Most jobs held, every page together.
pub const MAX_ROWS: usize = 2_000;
/// Rows of one `fuzz results` window.
pub const WINDOW: usize = 200;
/// Windows start at a multiple of this.
const ALIGN: usize = 50;
/// Characters kept of one payload, extracted value or word in a held row.
pub const MAX_CELL_CHARS: usize = 256;
/// Extracted values kept per row.
pub const MAX_EXTRACTED: usize = 8;
/// Race results held.
pub const MAX_RACES: usize = 16;
/// Endpoints of a scan drawn in the detail.
pub const MAX_ENDPOINTS: usize = 50;
/// How often the view reads again while it is shown, on the TUI's tick.
pub const REFRESH: Duration = Duration::from_secs(2);

/// The result grid's columns: header and width.
const RACE_COLUMNS: [(&str, u16); 6] = [
    ("count", 6),
    ("state", 16),
    ("status", 7),
    ("length", 9),
    ("success", 8),
    ("flow", 9),
];
const MAX_RACE_ROWS: usize = 100;
const COLUMNS: [(&str, u16); 9] = [
    ("payload", 24),
    ("status", 6),
    ("length", 9),
    ("time ms", 8),
    ("similar", 7),
    ("diff", 9),
    ("outcome", 8),
    ("extracted", 24),
    ("flow", 7),
];

/// The pane the movement keys act on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Pane {
    /// The list of jobs.
    #[default]
    List,
    /// The detail (a fuzz or race grid, otherwise text).
    Detail,
}

/// One line of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListLine {
    /// A job (the row's index).
    Row(usize),
    /// More jobs exist than are held, or are being read.
    More,
    /// The jobs could not be read.
    Problem,
}

/// A window of fuzz rows the command gave.
#[derive(Debug)]
struct Window {
    query: Query,
    offset: usize,
    rows: Vec<FuzzRow>,
}

/// The fuzz grid of the selected job.
#[derive(Debug)]
struct FuzzState {
    job: Option<u64>,
    sort: FuzzSort,
    desc: bool,
    matched: bool,
    /// Rows in all (the matched ones with `m`), as `fuzz results` says.
    total: usize,
    window: Option<Window>,
    loading: bool,
    /// Bumped by every change of job, sort or filter; an older read is dropped.
    generation: u64,
    problem: Option<String>,
    grid: Grid,
}

impl FuzzState {
    const fn new() -> Self {
        Self {
            job: None,
            sort: FuzzSort::Seq,
            desc: false,
            matched: false,
            total: 0,
            window: None,
            loading: false,
            generation: 0,
            problem: None,
            grid: Grid::new(GRID_PANE, GRID_CELL),
        }
    }

    fn query(&self) -> Option<Query> {
        Some(Query {
            job: self.job?,
            sort: self.sort,
            desc: self.desc,
            matched: self.matched,
        })
    }

    /// Starts again for `job`: arrival order, every row, nothing held.
    fn reset_for(&mut self, job: u64) {
        self.job = Some(job);
        self.sort = FuzzSort::Seq;
        self.desc = false;
        self.matched = false;
        self.total = 0;
        self.grid.select(GridPos::default());
        self.restart();
    }

    /// Drops what is held (a new order or filter) and goes to the top. A read
    /// in flight stays so: when it returns, the rows wanted then are asked
    /// for (bn-qf6gq).
    fn restart(&mut self) {
        self.generation += 1;
        self.window = None;
        self.problem = None;
        let col = self.grid.selected().col;
        self.grid.select(GridPos { row: 0, col });
    }

    /// The held row `r`, if its window holds it.
    fn row(&self, r: usize) -> Option<&FuzzRow> {
        let w = self.window.as_ref()?;
        (self.query() == Some(w.query))
            .then(|| r.checked_sub(w.offset).and_then(|i| w.rows.get(i)))
            .flatten()
    }
}

/// The detail a status command gave, for one job.
#[derive(Debug)]
struct Held {
    id: u64,
    state: String,
    result: Result<Detail, String>,
}

/// The Jobs view. See the module docs.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the list's read states and the filter are independent flags, as in the Leads view"
)]
pub struct JobsView {
    read: bool,
    loading: bool,
    problem: Option<String>,
    rows: Vec<JobListed>,
    more: bool,
    running_only: bool,
    /// Bumped by every fresh read; a page of an older read is dropped.
    generation: u64,
    started: bool,
    /// `jobs list` calls the view sent.
    asked: u64,
    /// Status calls (`crawl`, `scan`, `fuzz`) the view sent.
    status_asked: u64,
    /// `fuzz results` calls the view sent.
    results_asked: u64,
    /// `jobs stop` calls the view sent.
    stops_asked: u64,
    selected: usize,
    /// The job the selection is on, so a re-read keeps it.
    selected_id: Option<u64>,
    /// The person has moved: a re-read keeps their place.
    moved: bool,
    detail: Option<Held>,
    detail_loading: Option<u64>,
    pane: Pane,
    detail_scroll: Cell<usize>,
    list_offset: Cell<usize>,
    list_page: Cell<usize>,
    built: Cell<usize>,
    fuzz: FuzzState,
    races: Vec<FlowRaced>,
    race_grid: Grid,
    race_grid_job: Option<u64>,
    last_race: Option<u64>,
    inbox: Arc<Mutex<Inbox>>,
    /// A flow `o` asked Flows to show, once its filter lands.
    pending_open: Option<u64>,
    /// The job the stop dialog asked about.
    pending_stop: Option<u64>,
    wait: Duration,
    refresh: Duration,
}

impl Default for JobsView {
    fn default() -> Self {
        Self {
            read: false,
            loading: false,
            problem: None,
            rows: Vec::new(),
            more: false,
            running_only: false,
            generation: 0,
            started: false,
            asked: 0,
            status_asked: 0,
            results_asked: 0,
            stops_asked: 0,
            selected: 0,
            selected_id: None,
            moved: false,
            detail: None,
            detail_loading: None,
            pane: Pane::List,
            detail_scroll: Cell::new(0),
            list_offset: Cell::new(0),
            list_page: Cell::new(1),
            built: Cell::new(0),
            fuzz: FuzzState::new(),
            races: Vec::new(),
            race_grid: Grid::new(GRID_PANE, GRID_CELL),
            race_grid_job: None,
            last_race: None,
            inbox: Arc::default(),
            pending_open: None,
            pending_stop: None,
            wait: Duration::ZERO,
            refresh: REFRESH,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a job in `state` can still be stopped and its numbers change.
fn live(state: &str) -> bool {
    matches!(state, "running" | "ending")
}

impl JobsView {
    // --- what tests and other bones read ---------------------------------

    /// Whether only the running jobs are listed.
    #[must_use]
    pub const fn running_only(&self) -> bool {
        self.running_only
    }

    /// Jobs held.
    #[must_use]
    pub const fn rows_held(&self) -> usize {
        self.rows.len()
    }

    /// The ids of the jobs held, in the order `jobs list` gave them.
    #[must_use]
    pub fn ids(&self) -> Vec<u64> {
        self.rows.iter().map(|r| r.id).collect()
    }

    /// The state of job `id` as the list last showed it.
    #[must_use]
    pub fn state_of(&self, id: u64) -> Option<&str> {
        self.rows
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.state.as_str())
    }

    /// List rows the last draw built: never more than fitted on screen.
    #[must_use]
    pub const fn rows_built(&self) -> usize {
        self.built.get()
    }

    /// Result rows the last draw built: never more than fitted on screen.
    #[must_use]
    pub const fn grid_rows_built(&self) -> usize {
        self.fuzz.grid.built_rows()
    }

    /// `jobs list` calls the view sent so far.
    #[must_use]
    pub const fn list_calls(&self) -> u64 {
        self.asked
    }

    /// Status calls (`crawl status`, `scan status`, `fuzz status`) sent.
    #[must_use]
    pub const fn status_calls(&self) -> u64 {
        self.status_asked
    }

    /// `fuzz results` calls sent.
    #[must_use]
    pub const fn results_calls(&self) -> u64 {
        self.results_asked
    }

    /// `jobs stop` calls sent.
    #[must_use]
    pub const fn stop_calls(&self) -> u64 {
        self.stops_asked
    }

    /// The id of the selected job.
    #[must_use]
    pub fn selected_id(&self) -> Option<u64> {
        self.selected_row().map(|r| r.id)
    }

    /// The pane the movement keys act on.
    #[must_use]
    pub const fn pane(&self) -> Pane {
        self.pane
    }

    /// Rows the fuzz grid has in all, as the command says.
    #[must_use]
    pub const fn fuzz_total(&self) -> usize {
        self.fuzz.total
    }

    /// Rows of the fuzz grid held in memory.
    #[must_use]
    pub fn fuzz_held(&self) -> usize {
        self.fuzz.window.as_ref().map_or(0, |w| w.rows.len())
    }

    /// The most characters any one payload or extracted value held has (a
    /// held row is cut to [`MAX_CELL_CHARS`]).
    #[must_use]
    pub fn fuzz_longest_value(&self) -> usize {
        let Some(w) = &self.fuzz.window else { return 0 };
        w.rows
            .iter()
            .flat_map(|r| {
                r.payloads
                    .iter()
                    .chain(r.extracted.keys())
                    .chain(r.extracted.values())
                    .chain(r.diff.iter())
                    .chain(std::iter::once(&r.outcome))
            })
            // cap: the bound is on characters held (MAX_CELL_CHARS)
            .map(|s| s.chars().count())
            .max()
            .unwrap_or(0)
    }

    /// The fuzz grid's order: the column and whether it is descending.
    #[must_use]
    pub const fn fuzz_order(&self) -> (FuzzSort, bool) {
        (self.fuzz.sort, self.fuzz.desc)
    }

    /// The fuzz grid's selected row and column.
    #[must_use]
    pub const fn fuzz_selected(&self) -> GridPos {
        self.fuzz.grid.selected()
    }

    /// Races held (the replies of `flows race` this session ran).
    #[must_use]
    pub const fn races_held(&self) -> usize {
        self.races.len()
    }

    /// Selected cell in the race result grid.
    #[must_use]
    pub const fn race_selected(&self) -> GridPos {
        self.race_grid.selected()
    }

    /// Sets the period of the periodic read (default [`REFRESH`]); for tests.
    pub const fn set_refresh(&mut self, every: Duration) {
        self.refresh = every;
    }

    /// Takes in the reply of the last command the app ran: a `flows race`
    /// reply names its job and holds the grouped table, which no command
    /// gives back later. Called by the app on its tick; it asks nothing.
    pub fn note_command(&mut self, done: Option<&CommandDone>) {
        let Some(done) = done.filter(|d| d.call.command == "flows.race") else {
            return;
        };
        let Ok(envelope) = &done.result else { return };
        let Some(job) = envelope
            .value
            .get("job")
            .and_then(serde_json::Value::as_u64)
        else {
            return;
        };
        if self.last_race == Some(job) {
            return;
        }
        let Ok(race) = teapot_api::registry::from_wire::<FlowRaced>(envelope.value.clone()) else {
            return;
        };
        self.last_race = Some(job);
        self.races.retain(|r| r.job != Some(job));
        self.races.push(race);
        if self.races.len() > MAX_RACES {
            self.races.remove(0);
        }
        self.reconcile_race_grid();
    }

    // --- lines ---------------------------------------------------------------

    /// Lines the list has.
    #[must_use]
    pub fn line_count(&self) -> usize {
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

    fn selected_row(&self) -> Option<&JobListed> {
        self.rows.get(self.selected)
    }

    /// Whether the selected job is a fuzz job (its grid is drawn).
    fn fuzz_selected_job(&self) -> Option<u64> {
        self.selected_row()
            .filter(|r| r.kind == "fuzz")
            .map(|r| r.id)
    }

    fn selected_race(&self) -> Option<&FlowRaced> {
        let job = self.selected_row().filter(|r| r.kind == "race")?;
        self.races.iter().find(|r| r.job == Some(job.id))
    }

    fn reconcile_race_grid(&mut self) {
        let job = self.selected_race().and_then(|r| r.job);
        if self.race_grid_job == job {
            let pos = self.race_grid.selected();
            self.race_grid.select(GridPos {
                row: pos.row.min(self.race_rows().saturating_sub(1)),
                col: pos.col,
            });
        } else {
            self.race_grid_job = job;
            self.race_grid.select(GridPos::default());
            self.detail_scroll.set(0);
        }
    }

    fn race_rows(&self) -> usize {
        self.selected_race().map_or(0, |r| {
            r.groups
                .iter()
                .take(MAX_RACE_ROWS + 1)
                .fold(0usize, |n, g| n.saturating_add(g.flows.len().max(1)))
                .min(MAX_RACE_ROWS)
        })
    }

    fn race_row(
        &self,
        mut row: usize,
    ) -> Option<(&teapot_api::commands::flows_race::RaceGroup, Option<u64>)> {
        if row >= MAX_RACE_ROWS {
            return None;
        }
        for group in &self.selected_race()?.groups {
            let count = group.flows.len().max(1);
            if row < count {
                return Some((group, group.flows.get(row).copied()));
            }
            row -= count;
        }
        None
    }

    /// Moves the selection by `delta` jobs.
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

    /// After rows changed: the selection stays on the same job when the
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
        self.selected_id = self.selected_row().map(|r| r.id);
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
        self.detail_scroll.set(0);
        self.list_offset.set(0);
        self.reconcile_race_grid();
    }
}

// ---- the app's slots --------------------------------------------------------

impl App {
    /// The Jobs view.
    #[must_use]
    pub const fn jobs(&self) -> &JobsView {
        &self.jobs
    }

    /// The Jobs view, to change it (tests set the read's period).
    pub const fn jobs_mut(&mut self) -> &mut JobsView {
        &mut self.jobs
    }
}

/// The tick: the first read when the view is shown, then a read every
/// [`REFRESH`] of tick time while it is shown. With another view open it does
/// nothing at all.
pub(crate) fn on_tick(app: &mut App, dt: Duration) -> Cmd<Msg> {
    if app.shell().view() != View::Jobs {
        return Cmd::None;
    }
    if !app.jobs.started {
        return read_all(app);
    }
    let v = &mut app.jobs;
    v.wait = v.wait.saturating_add(dt);
    if v.wait >= v.refresh {
        return refresh(app);
    }
    Cmd::None
}

/// One periodic read: the first page of the list, and what the selected job
/// shows while it runs.
fn refresh(app: &mut App) -> Cmd<Msg> {
    app.jobs.wait = Duration::ZERO;
    let live_selected = app.jobs.selected_row().is_some_and(|r| live(&r.state));
    let mut cmds = Vec::new();
    if !app.jobs.loading && !app.jobs.paged_deep() {
        cmds.push(read_all(app));
    }
    cmds.push(ensure_detail(app, live_selected));
    cmds.push(ensure_window(app, live_selected));
    Cmd::Batch(cmds)
}

/// The Dirty slot: a flow `o` asked for is selected once the cleared filter
/// has landed.
pub(crate) fn on_dirty(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.jobs.pending_open else {
        return Cmd::None;
    };
    if let Some(cmd) = crate::views::flows::select_flow(app, id) {
        app.jobs.pending_open = None;
        return cmd;
    }
    if app.filter().applied().is_some_and(|a| a.text.is_empty()) {
        app.jobs.pending_open = None;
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

/// The mouse slot: a click on a job selects it, a click on a result cell
/// selects the cell; the wheel moves in the pane it is over.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> Cmd<Msg> {
    if mouse.kind == MouseKind::Down(MouseButton::Left)
        && let Some(hit) = mouse.hit
        && hit.target == LIST_ROW
    {
        let v = &mut app.jobs;
        if hit.index < v.rows.len() {
            v.selected = hit.index;
            v.moved = true;
            v.selected_id = v.selected_row().map(|r| r.id);
            v.pane = Pane::List;
            return after_move(app);
        }
        return Cmd::None;
    }
    if let Some(wheel) = wheel_over_any(mouse, &[LIST_PANE, LIST_ROW]) {
        app.jobs.step(wheel.rows());
        return after_move(app);
    }
    if app.jobs.selected_race().is_some()
        && let Some(wheel) = wheel_over_any(mouse, &[RACE_SUMMARY])
    {
        let at = app
            .jobs
            .detail_scroll
            .get()
            .saturating_add_signed(wheel.rows());
        app.jobs.detail_scroll.set(at);
        return Cmd::None;
    }
    if app.jobs.fuzz_selected_job().is_some() {
        let (rows, cols) = (app.jobs.fuzz.total, COLUMNS.len());
        if app.jobs.fuzz.grid.on_mouse(mouse, rows, cols) {
            app.jobs.pane = Pane::Detail;
            app.jobs.fuzz.problem = None;
            return ensure_window(app, false);
        }
    }
    if app.jobs.selected_race().is_some() {
        let rows = app.jobs.race_rows();
        if app.jobs.race_grid.on_mouse(mouse, rows, RACE_COLUMNS.len()) {
            app.jobs.pane = Pane::Detail;
            return Cmd::None;
        }
    }
    Cmd::None
}

// ---- reading ----------------------------------------------------------------

/// Reads the first page again.
fn read_all(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.jobs;
    v.started = true;
    v.wait = Duration::ZERO;
    let Some(client) = app.client.clone() else {
        let v = &mut app.jobs;
        v.read = true;
        v.loading = false;
        v.problem = Some("no engine is connected".to_owned());
        return Cmd::None;
    };
    let v = &mut app.jobs;
    v.generation += 1;
    read_page(v, &client, None)
}

/// One read of the list runs at a time (bn-qf6gq): with one in flight nothing
/// is asked, and its page, of an older generation by then, asks again
/// ([`take_page`]).
fn read_page(
    v: &mut JobsView,
    client: &crate::app::client::SharedClient,
    before: Option<u64>,
) -> Cmd<Msg> {
    if v.loading {
        return Cmd::None;
    }
    v.loading = true;
    v.asked += 1;
    let generation = v.generation;
    let running_only = v.running_only;
    let inbox = Arc::clone(&v.inbox);
    let client = client.clone();
    Cmd::task(move || {
        let result = load::read_page(&client, running_only, before);
        lock(&inbox).pages.push(load::Page {
            generation,
            append: before.is_some(),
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
    let v = &mut app.jobs;
    let near = v.selected.saturating_add(PREFETCH) >= v.rows.len();
    if !near || !v.more || v.loading || v.rows.len() >= MAX_ROWS {
        return Cmd::None;
    }
    let Some(before) = v.rows.last().map(|r| r.id) else {
        return Cmd::None;
    };
    read_page(v, &client, Some(before))
}

/// Reads the selected job's own status unless it is held (for this state of
/// the job) or being read. `force` reads it again (the job is running).
fn ensure_detail(app: &mut App, force: bool) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.jobs;
    let Some(row) = v.selected_row() else {
        return Cmd::None;
    };
    let (id, kind, state) = (row.id, row.kind.clone(), row.state.clone());
    if load::status_command(&kind).is_none() || v.detail_loading.is_some() {
        return Cmd::None;
    }
    let held = v
        .detail
        .as_ref()
        .is_some_and(|d| d.id == id && d.state == state);
    if held && !force {
        return Cmd::None;
    }
    v.detail_loading = Some(id);
    v.status_asked += 1;
    let inbox = Arc::clone(&v.inbox);
    Cmd::task(move || {
        let result = load::read_detail(&client, id, &kind);
        lock(&inbox)
            .details
            .push(load::DetailRead { id, state, result });
        Msg::Action(ARRIVED)
    })
}

/// Reads the window of fuzz rows around the grid's selection when the one
/// held does not cover it (or `force`: the job runs, so the rows grow). A
/// change of selected job starts the grid again for the new one.
fn ensure_window(app: &mut App, force: bool) -> Cmd<Msg> {
    let Some(id) = app.jobs.fuzz_selected_job() else {
        return Cmd::None;
    };
    let v = &mut app.jobs;
    if v.fuzz.job != Some(id) {
        v.fuzz.reset_for(id);
    }
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let f = &mut app.jobs.fuzz;
    let Some(query) = f.query() else {
        return Cmd::None;
    };
    if f.loading || (f.problem.is_some() && !force) {
        return Cmd::None;
    }
    let sel = f.grid.selected().row;
    let page = f.grid.page();
    let lo = sel.saturating_sub(page);
    let hi = sel.saturating_add(page + 1).min(f.total);
    let covered = f.window.as_ref().is_some_and(|w| {
        w.query == query && lo >= w.offset && hi <= w.offset.saturating_add(w.rows.len())
    });
    if covered && !force {
        return Cmd::None;
    }
    let offset = sel.saturating_sub(WINDOW / 2) / ALIGN * ALIGN;
    f.loading = true;
    app.jobs.results_asked += 1;
    let generation = app.jobs.fuzz.generation;
    let inbox = Arc::clone(&app.jobs.inbox);
    Cmd::task(move || {
        let result = load::read_results(&client, query, offset, WINDOW);
        lock(&inbox).results.push(load::ResultsRead {
            generation,
            query,
            result,
        });
        Msg::Action(ARRIVED)
    })
}

/// What follows a move of the selection: its detail, its rows, maybe a page.
fn after_move(app: &mut App) -> Cmd<Msg> {
    app.jobs.detail_scroll.set(0);
    app.jobs.reconcile_race_grid();
    Cmd::Batch(vec![
        prefetch(app),
        ensure_detail(app, false),
        ensure_window(app, false),
    ])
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
    let inbox = Arc::clone(&app.jobs.inbox);
    Cmd::task(move || {
        let done = load::run(&client, kind, command, &call);
        lock(&inbox).done.push(done);
        Msg::Action(ARRIVED)
    })
}

// ---- arrivals ---------------------------------------------------------------

/// [`ARRIVED`]: takes in everything the workers left.
pub fn arrived(app: &mut App) -> Cmd<Msg> {
    let (pages, details, results, done) = {
        let mut inbox = lock(&app.jobs.inbox);
        (
            std::mem::take(&mut inbox.pages),
            std::mem::take(&mut inbox.details),
            std::mem::take(&mut inbox.results),
            std::mem::take(&mut inbox.done),
        )
    };
    let mut cmds = Vec::new();
    for page in pages {
        cmds.push(take_page(app, page));
    }
    for read in details {
        let v = &mut app.jobs;
        v.detail_loading = None;
        v.detail = Some(Held {
            id: read.id,
            state: read.state,
            result: read.result,
        });
    }
    for read in results {
        take_results(app, read);
    }
    for d in done {
        cmds.push(take_done(app, d));
    }
    cmds.push(prefetch(app));
    cmds.push(ensure_detail(app, false));
    cmds.push(ensure_window(app, false));
    Cmd::Batch(cmds)
}

fn take_page(app: &mut App, page: load::Page) -> Cmd<Msg> {
    let v = &mut app.jobs;
    v.loading = false;
    if page.generation != v.generation {
        return read_all(app);
    }
    v.read = true;
    match page.result {
        Ok(listed) => {
            v.problem = None;
            if !page.append {
                v.rows.clear();
            }
            let room = MAX_ROWS.saturating_sub(v.rows.len());
            let mut rows = listed.rows;
            rows.truncate(room);
            v.rows.extend(rows);
            v.more = listed.more && v.rows.len() < MAX_ROWS;
        }
        Err(why) => {
            v.problem = Some(why);
            v.more = false;
        }
    }
    v.relocate();
    v.reconcile_race_grid();
    Cmd::None
}

fn take_results(app: &mut App, read: load::ResultsRead) {
    let running = app.jobs.selected_row().is_some_and(|r| live(&r.state));
    let f = &mut app.jobs.fuzz;
    f.loading = false;
    if read.generation != f.generation {
        // `arrived` asks for the window wanted now.
        return;
    }
    match read.result {
        Ok(results) => {
            f.problem = None;
            let old_total = f.total;
            f.total = usize::try_from(results.total).unwrap_or(usize::MAX);
            f.window = Some(Window {
                query: read.query,
                offset: usize::try_from(results.offset).unwrap_or(usize::MAX),
                rows: results.rows,
            });
            // A running job's grid follows its tail when the selection sat on
            // the last row of the order the rows arrive in.
            let selected = f.grid.selected();
            let following = running
                && f.sort == FuzzSort::Seq
                && !f.desc
                && old_total > 0
                && f.total > old_total
                && selected.row + 1 >= old_total;
            if following {
                f.grid.select(GridPos {
                    row: f.total - 1,
                    col: selected.col,
                });
            }
        }
        Err(why) => f.problem = Some(why),
    }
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
        (DoneKind::Stop(id), Ok(envelope)) => {
            app.show_result(Role::Success, &load::stopped_line(id, envelope.value));
            // The job's row and its own numbers are read again at once.
            app.jobs.detail = None;
            app.jobs.fuzz.problem = None;
            let live_selected = app.jobs.selected_row().is_some_and(|r| r.id == id);
            Cmd::Batch(vec![
                read_all(app),
                ensure_detail(app, live_selected),
                ensure_window(app, live_selected),
            ])
        }
    }
}

// ---- actions ----------------------------------------------------------------

/// `7`, `B`, a click on the header's `jobs: N`: shows the Jobs view (read at
/// once the first time).
pub fn show(app: &mut App) -> Cmd<Msg> {
    app.focus_view(View::Jobs);
    if app.jobs.started {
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

/// `6` in the view: Leads.
pub fn show_leads(app: &mut App) -> Cmd<Msg> {
    crate::views::leads::show(app)
}

/// Ctrl-R: reads everything again.
pub fn reread(app: &mut App) -> Cmd<Msg> {
    app.jobs.detail = None;
    if app.jobs.fuzz.job.is_some() {
        app.jobs.fuzz.restart();
    }
    Cmd::Batch(vec![
        read_all(app),
        ensure_detail(app, true),
        ensure_window(app, true),
    ])
}

/// The movements the keys make.
#[derive(Debug, Clone, Copy)]
enum Go {
    Rows(isize),
    Cols(isize),
    Pages(isize),
    First,
    Last,
}

/// Moves in the pane that has the keys: the list's selection, the fuzz
/// grid's selected cell, or the detail text's scroll.
fn go(app: &mut App, to: Go) -> Cmd<Msg> {
    match (app.jobs.pane, app.jobs.fuzz_selected_job()) {
        (Pane::Detail, Some(_)) => {
            let f = &mut app.jobs.fuzz;
            let GridPos { row, col } = f.grid.selected();
            let last_row = f.total.saturating_sub(1);
            let last_col = COLUMNS.len() - 1;
            let page = f.grid.page();
            let pos = match to {
                Go::Rows(d) => GridPos {
                    row: row.saturating_add_signed(d).min(last_row),
                    col,
                },
                Go::Pages(d) => GridPos {
                    row: row
                        .saturating_add_signed(d.saturating_mul(isize::try_from(page).unwrap_or(1)))
                        .min(last_row),
                    col,
                },
                Go::Cols(d) => GridPos {
                    row,
                    col: col.saturating_add_signed(d).min(last_col),
                },
                Go::First => GridPos { row: 0, col },
                Go::Last => GridPos { row: last_row, col },
            };
            f.grid.select(pos);
            f.problem = None;
            ensure_window(app, false)
        }
        (Pane::Detail, None) if app.jobs.selected_race().is_some() => {
            let rows = app.jobs.race_rows();
            let grid = &mut app.jobs.race_grid;
            let GridPos { row, col } = grid.selected();
            let last_row = rows.saturating_sub(1);
            let page = grid.page();
            let pos = match to {
                Go::Rows(d) => GridPos {
                    row: row.saturating_add_signed(d).min(last_row),
                    col,
                },
                Go::Pages(d) => GridPos {
                    row: row
                        .saturating_add_signed(d.saturating_mul(isize::try_from(page).unwrap_or(1)))
                        .min(last_row),
                    col,
                },
                Go::Cols(d) => GridPos {
                    row: row.min(last_row),
                    col: col.saturating_add_signed(d).min(RACE_COLUMNS.len() - 1),
                },
                Go::First => GridPos { row: 0, col },
                Go::Last => GridPos { row: last_row, col },
            };
            grid.select(pos);
            Cmd::None
        }
        (Pane::Detail, None) => {
            let page = isize::try_from(app.jobs.list_page.get().max(1)).unwrap_or(1);
            let delta = match to {
                Go::Rows(d) => d,
                Go::Pages(d) => d.saturating_mul(page),
                Go::Cols(_) => 0,
                Go::First => isize::MIN / 2,
                Go::Last => isize::MAX / 2,
            };
            let at = app.jobs.detail_scroll.get().saturating_add_signed(delta);
            app.jobs.detail_scroll.set(at);
            Cmd::None
        }
        (Pane::List, _) => {
            let page = isize::try_from(app.jobs.list_page.get().max(1)).unwrap_or(1);
            let delta = match to {
                Go::Rows(d) => d,
                Go::Pages(d) => d.saturating_mul(page),
                Go::Cols(_) => 0,
                Go::First => isize::MIN / 2,
                Go::Last => isize::MAX / 2,
            };
            app.jobs.step(delta);
            after_move(app)
        }
    }
}

/// `j`, Down.
pub fn down(app: &mut App) -> Cmd<Msg> {
    go(app, Go::Rows(1))
}

/// `k`, Up.
pub fn up(app: &mut App) -> Cmd<Msg> {
    go(app, Go::Rows(-1))
}

/// `l`, Right: the next column of the result grid.
pub fn right(app: &mut App) -> Cmd<Msg> {
    go(app, Go::Cols(1))
}

/// `h`, Left: the previous column of the result grid.
pub fn left(app: &mut App) -> Cmd<Msg> {
    go(app, Go::Cols(-1))
}

/// `PageDown`.
pub fn page_down(app: &mut App) -> Cmd<Msg> {
    go(app, Go::Pages(1))
}

/// `PageUp`.
pub fn page_up(app: &mut App) -> Cmd<Msg> {
    go(app, Go::Pages(-1))
}

/// Home, `g g`.
pub fn first(app: &mut App) -> Cmd<Msg> {
    go(app, Go::First)
}

/// End, `G`.
pub fn last(app: &mut App) -> Cmd<Msg> {
    go(app, Go::Last)
}

/// Scroll the race summary independently of the selected result cell.
pub fn race_summary_up(app: &mut App) -> Cmd<Msg> {
    if app.jobs.selected_race().is_some() {
        app.jobs
            .detail_scroll
            .set(app.jobs.detail_scroll.get().saturating_sub(1));
    }
    Cmd::None
}

/// Scroll the race summary independently of the selected result cell.
pub fn race_summary_down(app: &mut App) -> Cmd<Msg> {
    if app.jobs.selected_race().is_some() {
        app.jobs
            .detail_scroll
            .set(app.jobs.detail_scroll.get().saturating_add(1));
    }
    Cmd::None
}

/// Tab: the keys move between the list and the detail.
pub const fn switch_focus(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.jobs;
    v.pane = match v.pane {
        Pane::List => Pane::Detail,
        Pane::Detail => Pane::List,
    };
    Cmd::None
}

/// Enter: from the list to the detail; on a result row, its flow in Flows.
pub fn enter(app: &mut App) -> Cmd<Msg> {
    if app.jobs.pane == Pane::List {
        app.jobs.pane = Pane::Detail;
        return Cmd::None;
    }
    open_flow_of_row(app)
}

/// `o`: shows the flow of the selected result row in Flows.
pub fn open_flow(app: &mut App) -> Cmd<Msg> {
    open_flow_of_row(app)
}

fn open_flow_of_row(app: &mut App) -> Cmd<Msg> {
    if app.jobs.selected_race().is_some() {
        let id = app
            .jobs
            .race_row(app.jobs.race_grid.selected().row)
            .and_then(|(_, flow)| flow);
        return if let Some(id) = id {
            open_flow_id(app, id)
        } else {
            app.show_result(Role::Warning, "This race result has no flow");
            Cmd::None
        };
    }
    let f = &app.jobs.fuzz;
    let row = f.grid.selected().row;
    if app.jobs.fuzz_selected_job().is_none() {
        app.show_result(
            Role::Warning,
            "A result row's flow is opened from a fuzz job's grid (Tab, then o)",
        );
        return Cmd::None;
    }
    let Some(found) = f.row(row) else {
        app.show_result(Role::Warning, "That result row has not been read yet");
        return Cmd::None;
    };
    let Some(id) = found.flow else {
        app.show_result(
            Role::Warning,
            &format!("Result row {} sent no request: it has no flow", found.seq),
        );
        return Cmd::None;
    };
    open_flow_id(app, id)
}

fn open_flow_id(app: &mut App, id: u64) -> Cmd<Msg> {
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
            app.jobs.pending_open = Some(id);
            cmd
        }
        Err(e) => {
            app.toast(Level::Error, &format!("filter: {e}"));
            Cmd::None
        }
    }
}

/// The result column a sort key on column `col` orders by.
const fn sort_of(col: usize) -> Option<FuzzSort> {
    match col {
        0 => Some(FuzzSort::Seq),
        1 => Some(FuzzSort::Status),
        2 => Some(FuzzSort::Length),
        3 => Some(FuzzSort::Time),
        4 => Some(FuzzSort::Similarity),
        _ => None,
    }
}

/// `s`: orders the fuzz rows by the selected column (the command sorts, the
/// view asks); the payload column is the order sent. The same column again
/// flips the order.
pub fn sort(app: &mut App) -> Cmd<Msg> {
    if app.jobs.fuzz_selected_job().is_none() {
        app.show_result(Role::Muted, "Sorting is for a fuzz job's result rows");
        return Cmd::None;
    }
    let f = &mut app.jobs.fuzz;
    let Some(by) = sort_of(f.grid.selected().col) else {
        app.show_result(
            Role::Warning,
            "Sort by the payload column (the order sent), status, length, time ms or similar",
        );
        return Cmd::None;
    };
    if f.sort == by {
        f.desc = !f.desc;
    } else {
        f.sort = by;
        f.desc = false;
    }
    f.restart();
    let line = format!(
        "fuzz results: sorted by {} {}",
        f.sort.as_str(),
        if f.desc { "descending" } else { "ascending" }
    );
    app.show_result(Role::Muted, &line);
    ensure_window(app, true)
}

/// `m`: only the rows the match rule held on, or every row.
pub fn toggle_matched(app: &mut App) -> Cmd<Msg> {
    if app.jobs.fuzz_selected_job().is_none() {
        app.show_result(
            Role::Muted,
            "The match filter is for a fuzz job's result rows",
        );
        return Cmd::None;
    }
    let f = &mut app.jobs.fuzz;
    f.matched = !f.matched;
    f.restart();
    let line = if f.matched {
        "fuzz results: only the rows the match rule held on"
    } else {
        "fuzz results: every row"
    };
    app.show_result(Role::Muted, line);
    ensure_window(app, true)
}

/// `f`: every job, or only the running ones.
pub fn toggle_running(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.jobs;
    v.running_only = !v.running_only;
    v.reset();
    let line = if app.jobs.running_only {
        "jobs: showing the running jobs"
    } else {
        "jobs: showing every job"
    };
    app.show_result(Role::Muted, line);
    read_all(app)
}

/// `x`: asks whether to stop the selected job (and what that does). Only the
/// yes sends `jobs stop`.
pub fn stop(app: &mut App) -> Cmd<Msg> {
    let Some(row) = app.jobs.selected_row().cloned() else {
        app.show_result(Role::Warning, "There is no job to stop");
        return Cmd::None;
    };
    if !live(&row.state) {
        app.show_result(
            Role::Muted,
            &format!(
                "job #{} has ended ({}); there is nothing to stop",
                row.id,
                dialog::word(&row.state)
            ),
        );
        return Cmd::None;
    }
    app.jobs.pending_stop = Some(row.id);
    app.confirm(
        Confirm::new(
            "Stop job",
            dialog::stop_question(&row),
            Msg::Action(STOP_CONFIRMED),
        )
        .labels("Stop it", "Keep running"),
    );
    Cmd::None
}

/// The yes of the stop dialog: `jobs stop` for that one job. The dialog named
/// the job and what stopping does; it is the confirmation the call carries.
pub fn stop_confirmed(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.jobs.pending_stop.take() else {
        return Cmd::None;
    };
    app.jobs.stops_asked += 1;
    app.show_result(Role::Muted, &format!("jobs stop {id}: stopping…"));
    send(
        app,
        DoneKind::Stop(id),
        "jobs.stop",
        Call::new("jobs.stop", load::stop_args(id)).confirmed(),
    )
}
