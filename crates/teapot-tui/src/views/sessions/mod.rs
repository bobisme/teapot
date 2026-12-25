//! The Sessions view.
//!
//! Plan 9.3, 10.1: the sessions (state, paused evidence,
//! logged-out rule, default marker), the authorization matrix
//! (`render_backend::grid`; Enter on a cell opens the diff overlay on its
//! reference and candidate flows) and the macros (steps, verified or not).
//! Actions: `sessions check`, `authz compare` on the Flows filter (confirm
//! naming the request count and units), `macros run` (confirm naming the
//! state-changing steps), `sessions use`.
//!
//! The view is a client of the engine like every other: each read and each
//! action is one registry command through the command client, run on a
//! worker. It never reads the store, and it has no way to ask for a
//! credential value: `sessions show` is always sent without `--values`, and
//! no key adds it.
//!
//! # Panels
//!
//! One panel at a time, chosen with Tab (Shift-Tab back) or a click on its
//! name in the view's first line:
//!
//! - **Sessions** (`sessions list`): one line per session: `*` for the
//!   project default, the name, the state (`active`, or `paused:` and the
//!   reason), what it sends (`cookies only` for a session without origins,
//!   else how many origins), its login macro and its logged-out rule. A
//!   paused session opens to its reason, its evidence flows (`sessions
//!   show`, ids only) and the fix (`sessions resume NAME`); Enter on an
//!   evidence flow shows it in Flows. Enter on a session opens or closes its
//!   lines (an active one lists its origins).
//! - **Matrix** (`authz matrix`): rows are endpoint shapes, columns the
//!   sessions (the model's abbreviations), a cell its mark (`Sp` public,
//!   `So` seen only as, `S!` check, `L` leak (another session's identity
//!   in the answer, whatever the class), `D` different, `O` own data, `N`
//!   denied, `B` blocked, `K` skipped, `R` reference, `.` untested) and the
//!   status. The mark is the meaning; the colour follows the class, and a
//!   surprising cell is bold in the warning colour and starts with `!`, so
//!   it reads without colour. A leak cell starts with `!` too, in its own
//!   colour (`Role::Leak`), and its words under the grid say `LEAK`. The first column (method and path) stays while the columns
//!   scroll. Under the grid the selected cell in words (class, reason,
//!   status, when, seen in) and the model's legend. Enter on a cell opens
//!   the diff overlay on the cell's first reference flow and its candidate
//!   flow, the two ids the model gives; a cell without them says why.
//!   Rows arrive a page ([`MATRIX_PAGE`]) at a time, surprising first: the
//!   next page is asked when the selection comes within [`PREFETCH`] rows of
//!   the end of what is held, never every page at once, and at most
//!   [`MAX_MATRIX_ROWS`] rows are held. An empty matrix shows the model's
//!   advice (`authz compare ...`).
//! - **Macros** (`macros list`): name, steps, `verified` or `unverified`
//!   (or `broken` with the reason), the session that logs in with it, and
//!   its last run. Enter opens its steps (`macros show`: number, method,
//!   URL template as written, `[changes state]`; never a value).
//!
//! # Keys (context `sessions`)
//!
//! | Key | Does |
//! |---|---|
//! | `4` (in Flows, Scripts, Sitemap) / `1` / `2` / `3` | show this view / Flows / Scripts / Sitemap |
//! | Tab / Shift-Tab | the next / previous panel |
//! | `j` `k` Down Up, `PageUp` `PageDown`, Home End, `g g` `G` | move in the panel |
//! | `h` `l` Left Right | move across the matrix's cells |
//! | Enter | open or close (Sessions, Macros); on an evidence flow, show it in Flows; in the matrix, the cell's diff |
//! | `c` | `sessions check NAME` on the selected session (two requests) |
//! | `u` | `sessions use NAME`: the selected session becomes the default |
//! | `R` | `sessions resume NAME` on the selected paused session, after a confirm |
//! | `a` | `authz compare` on the Flows filter: choose the sessions, see the dry run's flows, requests and units, confirm |
//! | `s` | the matrix's surprising rows only, or every row |
//! | `r` | `macros run NAME` on the selected macro: pick the session it is sent as (a stored session, `anon` or `none`; it starts on the one the macro logs in, else the default), then the confirm that names that session and its state-changing steps |
//! | Ctrl-R | read the sessions, the matrix and the macros again |
//!
//! Each action puts the command's result, or its refusal (message, reason
//! code and fix), on the status line. `authz compare` from the TUI sends GET
//! and HEAD only: `--methods all` is not offered in M4 (the help says so).
//! The comparison runs as an engine job (the header's `jobs: N`); the view
//! asks `jobs list` every [`JOB_POLL`] of tick time while its job runs, and
//! reads the matrix again when it ends. A macro that a session logs in with
//! is run as that session; any other as the project default.
//!
//! Mouse: a click on a panel name shows it, on a line selects it, on a cell
//! selects it; the wheel moves the selection.
//!
//! # Hostile text
//!
//! Paths, hosts, session and macro names, reasons and URL templates are
//! drawn through the grid adapter's fitter (`render_backend::grid::fit`):
//! control, bidirectional and invisible characters shown as escapes, cut to
//! the column with `…`, so a right-to-left override in a path cannot move
//! the grid's columns.
//!
//! Owner: bn-1upj (M4, notes/m4-layout.md).

mod dialog;
mod draw;
mod load;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::authz_compare::AuthzCompared;
use teapot_api::commands::authz_matrix::{LegendEntry, MatrixCell, MatrixRow};
use teapot_api::commands::macros::{MacroRow, StepView};
use teapot_api::commands::macros_run::MacroRun;
use teapot_api::commands::sessions::{DefaultChange, SessionResumed};
use teapot_api::commands::sessions_check::SessionCheck;
use teapot_api::registry::{CommandError, Envelope, WILL_DO, reason};

pub use self::dialog::{CHOICE, Choice, MACRO_CHOICE, MACRO_NAME as MACRO_DIALOG, NAME as DIALOG};
use self::load::{Done, DoneKind, Inbox, MatrixPage, SessionItem};
use crate::app::actions::{ActionGroup, ActionId};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::grid::{Grid, GridPos};
use crate::render_backend::hit::wheel_over_any;
use crate::render_backend::{Cmd, Key, KeyCode, Mouse, MouseButton, MouseKind, Role};
use crate::shell::toasts::Level;
use crate::views::View;

/// The action that shows the view.
pub const SHOW: ActionId = "sessions-view.show";
/// The action that takes in what a worker read or ran.
pub const ARRIVED: ActionId = "sessions-view.arrived";
/// The compare dialog's Enter: count what the chosen sessions would send.
pub const COMPARE_CHOSEN: ActionId = "sessions-view.compare-chosen";
/// bn-29ty: the macro dialog's Enter: ask what a run as the chosen session sends.
pub const MACRO_AS_CHOSEN: ActionId = "sessions-view.macro-as-chosen";

/// The view's movement keys: one footer hint and one help row.
pub const MOVE: ActionGroup = ActionGroup {
    chord: "↑↓←→",
    hint: "move",
    help: "Move: j/k or Up/Down, h/l or Left/Right across the matrix, PageUp/PageDown, \
           Home/End (g g, G)",
};

/// Hit target of a panel's name in the first line; the index is the panel.
pub const PANEL_TAB: &str = "sessions.panel";
/// Hit target of a list's area (the wheel).
pub const LIST_PANE: &str = "sessions.list";
/// Hit target of a list line; the index is the line.
pub const LIST_ROW: &str = "sessions.row";
/// Hit target of the matrix's area.
pub const GRID_PANE: &str = "sessions.grid";
/// Hit target of a matrix cell (`row * columns + column`).
pub const GRID_CELL: &str = "sessions.cell";

/// Most sessions held.
pub const MAX_SESSIONS: usize = 200;
/// Most paused sessions whose details (`sessions show`) one read asks for.
pub const MAX_SHOWN_PAUSED: usize = 32;
/// Most evidence flows listed under a paused session.
pub const MAX_EVIDENCE: usize = 20;
/// Most macros held.
pub const MAX_MACROS: usize = 500;
/// Most steps listed under a macro.
pub const MAX_STEPS: usize = 200;
/// Rows of one matrix page (`authz matrix --limit`).
pub const MATRIX_PAGE: u32 = 50;
/// Most matrix rows held, every page together.
pub const MAX_MATRIX_ROWS: usize = 2_000;
/// The next page is asked when the selection is this close to the end.
pub const PREFETCH: usize = 10;
/// How often a running comparison's job is looked for, on the TUI's tick.
pub const JOB_POLL: Duration = Duration::from_secs(2);

/// A panel of the view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Panel {
    /// The sessions list.
    #[default]
    Sessions,
    /// The authorization matrix.
    Matrix,
    /// The macros list.
    Macros,
}

impl Panel {
    /// The panels in Tab order.
    pub const ALL: [Self; 3] = [Self::Sessions, Self::Matrix, Self::Macros];

    /// The panel's name.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Sessions => "Sessions",
            Self::Matrix => "Matrix",
            Self::Macros => "Macros",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Sessions => 0,
            Self::Matrix => 1,
            Self::Macros => 2,
        }
    }
}

/// One line of the Sessions panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLine {
    /// The session itself.
    Session(usize),
    /// Why it is paused.
    Reason(usize),
    /// An evidence flow of the pause.
    Evidence(usize, u64),
    /// Evidence flows past [`MAX_EVIDENCE`].
    MoreEvidence(usize, usize),
    /// What resumes it.
    Fix(usize),
    /// One of its origins.
    Origin(usize, usize),
    /// It has no origins.
    CookiesOnly(usize),
    /// Its details could not be read.
    Problem(usize),
}

impl SessionLine {
    const fn session(self) -> usize {
        match self {
            Self::Session(i)
            | Self::Reason(i)
            | Self::Evidence(i, _)
            | Self::MoreEvidence(i, _)
            | Self::Fix(i)
            | Self::Origin(i, _)
            | Self::CookiesOnly(i)
            | Self::Problem(i) => i,
        }
    }
}

/// One line of the Macros panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroLine {
    /// The macro itself.
    Macro(usize),
    /// One of its steps.
    Step(usize, usize),
    /// Its steps are being read.
    Loading(usize),
    /// Its steps could not be read.
    Problem(usize),
}

impl MacroLine {
    const fn macro_index(self) -> usize {
        match self {
            Self::Macro(i) | Self::Step(i, _) | Self::Loading(i) | Self::Problem(i) => i,
        }
    }
}

/// A list's selection and scroll.
#[derive(Debug, Default)]
struct ListState {
    selected: usize,
    offset: std::cell::Cell<usize>,
    page: std::cell::Cell<usize>,
}

impl ListState {
    fn move_by(&mut self, delta: isize, len: usize) {
        self.selected = self
            .selected
            .saturating_add_signed(delta)
            .min(len.saturating_sub(1));
    }

    fn page(&self) -> usize {
        self.page.get().max(1)
    }
}

/// What a read of one part has come to.
#[derive(Debug, Default)]
struct Reading {
    read: bool,
    loading: bool,
    problem: Option<String>,
    /// bn-3p7w: a command changed what this part shows while a read was
    /// on its way (that read may be older than the change): read again
    /// once it lands.
    stale: bool,
}

#[derive(Debug, Default)]
struct SessionsPart {
    state: Reading,
    items: Vec<SessionItem>,
    /// Sessions whose lines are shown the other way from their default
    /// (a paused session opens by default, an active one does not).
    flipped: BTreeSet<String>,
    list: ListState,
}

#[derive(Debug)]
struct MatrixPart {
    state: Reading,
    sessions: Vec<String>,
    abbreviations: Vec<String>,
    legend: Vec<LegendEntry>,
    rows: Vec<MatrixRow>,
    more: bool,
    next_cursor: Option<String>,
    empty: bool,
    advice: Vec<String>,
    surprising_only: bool,
    /// Bumped by every fresh read; a page of an older read is dropped.
    generation: u64,
    /// `authz matrix` calls sent.
    asked: u64,
    grid: Grid,
}

impl Default for MatrixPart {
    fn default() -> Self {
        Self {
            state: Reading::default(),
            sessions: Vec::new(),
            abbreviations: Vec::new(),
            legend: Vec::new(),
            rows: Vec::new(),
            more: false,
            next_cursor: None,
            empty: false,
            advice: Vec::new(),
            surprising_only: false,
            generation: 0,
            asked: 0,
            grid: Grid::new(GRID_PANE, GRID_CELL),
        }
    }
}

#[derive(Debug, Default)]
struct MacrosPart {
    state: Reading,
    rows: Vec<MacroRow>,
    /// The macro whose steps are shown.
    open: Option<String>,
    steps: BTreeMap<String, Result<Vec<StepView>, String>>,
    list: ListState,
}

/// What a confirm dialog asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pending {
    /// bn-29ty: the macro whose session the dialog is choosing.
    MacroPick(String),
}

/// The Sessions view. See the module docs.
#[derive(Debug, Default)]
pub struct SessionsView {
    panel: Panel,
    sessions: SessionsPart,
    matrix: MatrixPart,
    macros: MacrosPart,
    inbox: Arc<Mutex<Inbox>>,
    pending: Option<Pending>,
    /// The comparisons this view started that are still running.
    jobs: Vec<u64>,
    job_wait: Duration,
    job_polling: bool,
    /// The period of the job poll (`None`: [`JOB_POLL`]).
    job_every: Option<Duration>,
    /// An evidence flow Enter asked Flows to show, once its filter lands.
    pending_open: Option<u64>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SessionsView {
    // --- what tests and other bones read ---------------------------------

    /// The panel shown.
    #[must_use]
    pub const fn panel(&self) -> Panel {
        self.panel
    }

    /// The sessions' names, in the engine's order.
    #[must_use]
    pub fn session_names(&self) -> Vec<String> {
        self.sessions
            .items
            .iter()
            .map(|i| i.row.name.clone())
            .collect()
    }

    /// The Sessions panel's lines.
    #[must_use]
    pub fn session_lines(&self) -> Vec<SessionLine> {
        let mut out = Vec::new();
        for (i, item) in self.sessions.items.iter().enumerate() {
            out.push(SessionLine::Session(i));
            if !self.is_open(item) {
                continue;
            }
            if item.row.state == "paused" {
                out.push(SessionLine::Reason(i));
                for id in item.evidence.iter().take(MAX_EVIDENCE) {
                    out.push(SessionLine::Evidence(i, *id));
                }
                if item.evidence.len() > MAX_EVIDENCE {
                    out.push(SessionLine::MoreEvidence(
                        i,
                        item.evidence.len() - MAX_EVIDENCE,
                    ));
                }
                if item.detail_problem.is_some() {
                    out.push(SessionLine::Problem(i));
                }
                out.push(SessionLine::Fix(i));
            }
            if item.row.origins.is_empty() {
                out.push(SessionLine::CookiesOnly(i));
            }
            for o in 0..item.row.origins.len().min(MAX_EVIDENCE) {
                out.push(SessionLine::Origin(i, o));
            }
        }
        out
    }

    /// The selected line of the Sessions panel.
    #[must_use]
    pub fn selected_session_line(&self) -> Option<SessionLine> {
        let lines = self.session_lines();
        lines
            .get(
                self.sessions
                    .list
                    .selected
                    .min(lines.len().saturating_sub(1)),
            )
            .copied()
    }

    /// The Macros panel's lines.
    #[must_use]
    pub fn macro_lines(&self) -> Vec<MacroLine> {
        let mut out = Vec::new();
        for (i, row) in self.macros.rows.iter().enumerate() {
            out.push(MacroLine::Macro(i));
            if self.macros.open.as_deref() != Some(row.name.as_str()) {
                continue;
            }
            match self.macros.steps.get(&row.name) {
                None => out.push(MacroLine::Loading(i)),
                Some(Err(_)) => out.push(MacroLine::Problem(i)),
                Some(Ok(steps)) => out.extend((0..steps.len()).map(|s| MacroLine::Step(i, s))),
            }
        }
        out
    }

    /// The selected cell of the matrix: its shape key and session.
    #[must_use]
    pub fn selected_cell(&self) -> Option<(String, String)> {
        let (row, cell) = self.cell_at(self.matrix.grid.selected())?;
        Some((row.shape_key.clone(), cell.session.clone()))
    }

    /// Matrix rows held (every page read so far).
    #[must_use]
    pub const fn matrix_rows(&self) -> usize {
        self.matrix.rows.len()
    }

    /// `authz matrix` calls sent so far.
    #[must_use]
    pub const fn matrix_asked(&self) -> u64 {
        self.matrix.asked
    }

    /// The first data column the grid drew last time.
    #[must_use]
    pub const fn matrix_col_offset(&self) -> usize {
        self.matrix.grid.col_offset()
    }

    /// The comparisons this view started that still run.
    #[must_use]
    pub fn running_jobs(&self) -> &[u64] {
        &self.jobs
    }

    /// Sets the period of the job poll (default [`JOB_POLL`]); for tests.
    pub const fn set_job_poll(&mut self, every: Duration) {
        self.job_every = Some(every);
    }

    // --- rows ----------------------------------------------------------------

    fn is_open(&self, item: &SessionItem) -> bool {
        let default = item.row.state == "paused";
        default != self.sessions.flipped.contains(&item.row.name)
    }

    fn selected_item(&self) -> Option<&SessionItem> {
        let line = self.selected_session_line()?;
        self.sessions.items.get(line.session())
    }

    fn selected_macro(&self) -> Option<&MacroRow> {
        let lines = self.macro_lines();
        let line = lines.get(self.macros.list.selected.min(lines.len().saturating_sub(1)))?;
        self.macros.rows.get(line.macro_index())
    }

    fn cell_at(&self, pos: GridPos) -> Option<(&MatrixRow, &MatrixCell)> {
        let row = self.matrix.rows.get(pos.row)?;
        let cell = row.cells.get(pos.col)?;
        Some((row, cell))
    }

    /// The session a macro logs in, from the sessions list.
    fn login_session(&self, name: &str) -> Option<&str> {
        self.sessions
            .items
            .iter()
            .find(|i| i.row.login.as_deref() == Some(name))
            .map(|i| i.row.name.as_str())
    }

    fn default_session(&self) -> Option<&str> {
        self.sessions
            .items
            .iter()
            .find(|i| i.row.default)
            .map(|i| i.row.name.as_str())
    }
}

// ---- the app's slots --------------------------------------------------------

impl App {
    /// The Sessions view.
    #[must_use]
    pub const fn sessions(&self) -> &SessionsView {
        &self.sessions
    }

    /// The Sessions view, to change it (tests set the job poll's period).
    pub const fn sessions_mut(&mut self) -> &mut SessionsView {
        &mut self.sessions
    }
}

/// The tick: the first read when the view is shown; while a comparison this
/// view started runs, `jobs list` every [`JOB_POLL`].
pub(crate) fn on_tick(app: &mut App, dt: Duration) -> Cmd<Msg> {
    let mut cmds = Vec::new();
    if app.shell().view() == View::Sessions {
        let v = &app.sessions;
        if !v.sessions.state.read && !v.sessions.state.loading {
            cmds.push(read_all(app));
        }
    }
    let v = &mut app.sessions;
    if !v.jobs.is_empty() && !v.job_polling {
        v.job_wait = v.job_wait.saturating_add(dt);
        if v.job_wait >= v.job_every.unwrap_or(JOB_POLL) {
            cmds.push(poll_jobs(app));
        }
    }
    Cmd::Batch(cmds)
}

/// The Dirty slot: an evidence flow Enter asked for is selected once the
/// cleared filter has landed.
pub(crate) fn on_dirty(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.sessions.pending_open else {
        return Cmd::None;
    };
    if let Some(cmd) = crate::views::flows::select_flow(app, id) {
        app.sessions.pending_open = None;
        return cmd;
    }
    if app.filter().applied().is_some_and(|a| a.text.is_empty()) {
        app.sessions.pending_open = None;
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

/// The mouse slot: panel names, list lines, the grid's cells and wheel.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> Cmd<Msg> {
    let v = &mut app.sessions;
    if mouse.kind == MouseKind::Down(MouseButton::Left)
        && let Some(hit) = mouse.hit
    {
        if hit.target == PANEL_TAB {
            if let Some(panel) = Panel::ALL.get(hit.index) {
                v.panel = *panel;
            }
            return Cmd::None;
        }
        if hit.target == LIST_ROW {
            match v.panel {
                Panel::Sessions => v.sessions.list.selected = hit.index,
                Panel::Macros => v.macros.list.selected = hit.index,
                Panel::Matrix => {}
            }
            return Cmd::None;
        }
    }
    match v.panel {
        Panel::Matrix => {
            let rows = v.matrix.rows.len();
            let cols = v.matrix.sessions.len();
            if v.matrix.grid.on_mouse(mouse, rows, cols) {
                return follow_pages(app);
            }
        }
        Panel::Sessions | Panel::Macros => {
            if let Some(wheel) = wheel_over_any(mouse, &[LIST_PANE, LIST_ROW]) {
                let delta = wheel.rows();
                move_lists(app, delta);
            }
        }
    }
    Cmd::None
}

// ---- reading ----------------------------------------------------------------

fn no_engine(app: &mut App) {
    let why = "no engine is connected".to_owned();
    let v = &mut app.sessions;
    for state in [
        &mut v.sessions.state,
        &mut v.matrix.state,
        &mut v.macros.state,
    ] {
        state.read = true;
        state.loading = false;
        state.problem = Some(why.clone());
    }
}

/// Reads the sessions, the matrix's first page and the macros (three
/// workers).
fn read_all(app: &mut App) -> Cmd<Msg> {
    if app.client.is_none() {
        no_engine(app);
        return Cmd::None;
    }
    Cmd::Batch(vec![read_sessions(app), read_matrix(app), read_macros(app)])
}

fn read_sessions(app: &mut App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.sessions;
    if v.sessions.state.loading {
        return Cmd::None;
    }
    v.sessions.state.loading = true;
    let inbox = Arc::clone(&v.inbox);
    Cmd::task(move || {
        let read = load::read_sessions(&client);
        lock(&inbox).sessions = Some(read);
        Msg::Action(ARRIVED)
    })
}

/// Reads the matrix from its first page again. One read runs at a time
/// (bn-qf6gq): with one in flight nothing is asked, and its page, of an older
/// generation by then, asks again ([`take_matrix`]).
fn read_matrix(app: &mut App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let m = &mut app.sessions.matrix;
    m.generation += 1;
    if m.state.loading {
        return Cmd::None;
    }
    m.state.loading = true;
    m.asked += 1;
    let generation = m.generation;
    let surprising = m.surprising_only;
    let inbox = Arc::clone(&app.sessions.inbox);
    Cmd::task(move || {
        let result = load::read_matrix(&client, surprising, None);
        lock(&inbox).matrix = Some(MatrixPage {
            generation,
            append: false,
            result,
        });
        Msg::Action(ARRIVED)
    })
}

/// Asks the next page when the selection nears the end of what is held.
fn follow_pages(app: &mut App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let m = &mut app.sessions.matrix;
    let near = m.grid.selected().row.saturating_add(PREFETCH) >= m.rows.len();
    if !near || !m.more || m.state.loading || m.rows.len() >= MAX_MATRIX_ROWS {
        return Cmd::None;
    }
    let Some(after) = m.next_cursor.clone() else {
        return Cmd::None;
    };
    m.state.loading = true;
    m.asked += 1;
    let generation = m.generation;
    let surprising = m.surprising_only;
    let inbox = Arc::clone(&app.sessions.inbox);
    Cmd::task(move || {
        let result = load::read_matrix(&client, surprising, Some(after));
        lock(&inbox).matrix = Some(MatrixPage {
            generation,
            append: true,
            result,
        });
        Msg::Action(ARRIVED)
    })
}

fn read_macros(app: &mut App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.sessions;
    if v.macros.state.loading {
        return Cmd::None;
    }
    v.macros.state.loading = true;
    let inbox = Arc::clone(&v.inbox);
    Cmd::task(move || {
        let read = load::read_macros(&client);
        lock(&inbox).macros = Some(read);
        Msg::Action(ARRIVED)
    })
}

fn read_steps(app: &App, name: String) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let inbox = Arc::clone(&app.sessions.inbox);
    Cmd::task(move || {
        let read = load::read_steps(&client, &name);
        lock(&inbox).steps = Some((name, read));
        Msg::Action(ARRIVED)
    })
}

fn poll_jobs(app: &mut App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let v = &mut app.sessions;
    v.job_polling = true;
    v.job_wait = Duration::ZERO;
    let inbox = Arc::clone(&v.inbox);
    Cmd::task(move || {
        let read = load::read_jobs(&client);
        lock(&inbox).jobs = Some(read);
        Msg::Action(ARRIVED)
    })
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
    let inbox = Arc::clone(&app.sessions.inbox);
    Cmd::task(move || {
        let done = load::run(&client, kind, command, &call);
        lock(&inbox).done.push(done);
        Msg::Action(ARRIVED)
    })
}

// ---- arrivals ---------------------------------------------------------------

/// [`ARRIVED`]: takes in everything the workers left.
pub fn arrived(app: &mut App) -> Cmd<Msg> {
    let (sessions, matrix, macros, steps, done, jobs) = {
        let mut inbox = lock(&app.sessions.inbox);
        (
            inbox.sessions.take(),
            inbox.matrix.take(),
            inbox.macros.take(),
            inbox.steps.take(),
            std::mem::take(&mut inbox.done),
            inbox.jobs.take(),
        )
    };
    let mut cmds = Vec::new();
    if let Some(read) = sessions {
        take_sessions(app, read);
        if std::mem::take(&mut app.sessions.sessions.state.stale) {
            cmds.push(read_sessions(app));
        }
    }
    if let Some(page) = matrix {
        cmds.push(take_matrix(app, page));
        cmds.push(follow_pages(app));
    }
    if let Some(read) = macros {
        let m = &mut app.sessions.macros;
        m.state.loading = false;
        m.state.read = true;
        match read {
            Ok(rows) => {
                m.rows = rows;
                m.state.problem = None;
                if m.open
                    .as_ref()
                    .is_some_and(|o| !m.rows.iter().any(|r| &r.name == o))
                {
                    m.open = None;
                }
            }
            Err(why) => m.state.problem = Some(why),
        }
        if std::mem::take(&mut app.sessions.macros.state.stale) {
            cmds.push(read_macros(app));
        }
    }
    if let Some((name, read)) = steps {
        app.sessions.macros.steps.insert(name, read);
    }
    for d in done {
        cmds.push(take_done(app, d));
    }
    if let Some(read) = jobs {
        cmds.push(take_jobs(app, read));
    }
    Cmd::Batch(cmds)
}

fn take_sessions(app: &mut App, read: Result<Vec<SessionItem>, String>) {
    let s = &mut app.sessions.sessions;
    s.state.loading = false;
    s.state.read = true;
    match read {
        Ok(items) => {
            // The selection stays on the same session.
            let keep = app.sessions.selected_item().map(|i| i.row.name.clone());
            let s = &mut app.sessions.sessions;
            s.items = items;
            s.state.problem = None;
            let names: BTreeSet<String> = s.items.iter().map(|i| i.row.name.clone()).collect();
            s.flipped.retain(|n| names.contains(n));
            if let Some(name) = keep {
                let lines = app.sessions.session_lines();
                if let Some(at) = lines.iter().position(|l| {
                    matches!(l, SessionLine::Session(i)
                        if app.sessions.sessions.items[*i].row.name == name)
                }) {
                    app.sessions.sessions.list.selected = at;
                }
            }
        }
        Err(why) => s.state.problem = Some(why),
    }
}

fn take_matrix(app: &mut App, page: MatrixPage) -> Cmd<Msg> {
    let m = &mut app.sessions.matrix;
    m.state.loading = false;
    if page.generation != m.generation {
        return read_matrix(app);
    }
    m.state.read = true;
    match page.result {
        Ok((matrix, advice)) => {
            m.state.problem = None;
            if !page.append {
                m.rows.clear();
                m.grid.select(GridPos::default());
            }
            let room = MAX_MATRIX_ROWS.saturating_sub(m.rows.len());
            let mut rows = matrix.rows;
            rows.truncate(room);
            m.rows.extend(rows);
            m.sessions = matrix.sessions;
            m.abbreviations = matrix.abbreviations;
            m.legend = matrix.legend;
            m.more = matrix.more;
            m.next_cursor = matrix.next_cursor;
            m.empty = matrix.empty;
            m.advice = advice;
        }
        Err(why) => {
            if !page.append {
                m.rows.clear();
            }
            m.state.problem = Some(why);
            m.more = false;
        }
    }
    Cmd::None
}

fn take_jobs(app: &mut App, read: Result<Vec<u64>, String>) -> Cmd<Msg> {
    let v = &mut app.sessions;
    v.job_polling = false;
    // A failed poll changes nothing: the next one asks again.
    let Ok(running) = read else {
        return Cmd::None;
    };
    let ended: Vec<u64> = v
        .jobs
        .iter()
        .copied()
        .filter(|j| !running.contains(j))
        .collect();
    if ended.is_empty() {
        return Cmd::None;
    }
    v.jobs.retain(|j| running.contains(j));
    let ids: Vec<String> = ended.iter().map(ToString::to_string).collect();
    app.show_result(
        Role::Success,
        &format!(
            "authz compare job {} ended: the matrix is read again",
            ids.join(", ")
        ),
    );
    read_matrix(app)
}

fn take_done(app: &mut App, done: Done) -> Cmd<Msg> {
    let Done {
        kind,
        command,
        call,
        result,
    } = done;
    // bn-e3up: a send refused for scope asks "Add <host> to scope and
    // send?"; yes asks again from the start (`retry_asking`), so the
    // confirmation the command wants comes back before anything is sent. The
    // refusal shows below as before.
    if let Err(e) = &result {
        let retry = crate::overlays::scope::freeze(app, &call.command, &call.args)
            .filter(|_| crate::overlays::scope::proves_nothing_sent(e))
            .map(|args| {
                let (kind, again) = retry_asking(&kind, Call::new(call.command, args));
                let run: crate::overlays::scope::RetryFn =
                    Box::new(move |app| send(app, kind, command, again));
                run
            });
        crate::overlays::scope::offer_retry(app, e, retry);
    }
    match (kind, result) {
        (DoneKind::MacroAsk { name, session }, Err(e))
            if e.reason() == reason::CONFIRMATION_REQUIRED =>
        {
            ask_macro(app, name, session, &e);
            Cmd::None
        }
        (_, Err(e)) => {
            app.show_result(Role::Error, &load::refusal(command, &e));
            // A refused check or resume may still have changed the state.
            Cmd::None
        }
        (DoneKind::Check(name), Ok(envelope)) => {
            let line = check_line(&name, &envelope);
            app.show_result(Role::Success, &line);
            reread_sessions(app)
        }
        (DoneKind::Use(name), Ok(envelope)) => {
            let line = teapot_api::registry::from_wire::<DefaultChange>(envelope.value)
                .map_or_else(
                    |_| format!("sessions use {name} · done"),
                    |c| {
                        let previous = c.previous.unwrap_or_else(|| "none".to_owned());
                        format!(
                            "default session: {} (was {previous}); written to {}",
                            c.default.as_deref().unwrap_or("none"),
                            c.config
                        )
                    },
                );
            app.show_result(Role::Success, &line);
            reread_sessions(app)
        }
        (DoneKind::Resume(name), Ok(envelope)) => {
            let line = teapot_api::registry::from_wire::<SessionResumed>(envelope.value)
                .map_or_else(|_| format!("sessions resume {name} · done"), |r| r.text());
            app.show_result(Role::Success, &line);
            reread_sessions(app)
        }
        (
            DoneKind::CompareDry {
                sessions,
                filter,
                reference,
            },
            Ok(envelope),
        ) => {
            match teapot_api::registry::from_wire::<AuthzCompared>(envelope.value) {
                Ok(plan) => ask_compare(app, sessions, filter, reference, &plan),
                Err(e) => app.show_result(
                    Role::Error,
                    &format!("authz compare answered something else: {e}"),
                ),
            }
            Cmd::None
        }
        (DoneKind::CompareRun, Ok(envelope)) => {
            match teapot_api::registry::from_wire::<AuthzCompared>(envelope.value) {
                Ok(run) => compare_started(app, &run),
                Err(e) => {
                    app.show_result(
                        Role::Error,
                        &format!("authz compare answered something else: {e}"),
                    );
                    Cmd::None
                }
            }
        }
        (DoneKind::MacroAsk { name, .. } | DoneKind::MacroRun(name), Ok(envelope)) => {
            let line = teapot_api::registry::from_wire::<MacroRun>(envelope.value).map_or_else(
                |e| format!("macros run {name} answered something else: {e}"),
                |run| macro_line(&run),
            );
            app.show_result(Role::Success, &line);
            read_macros(app)
        }
    }
}

/// What a refused call is sent as again: the state that asks, with the
/// original arguments and no yes, so a run the person confirmed is confirmed
/// again once the host is in scope (bn-e3up).
fn retry_asking(kind: &DoneKind, call: Call) -> (DoneKind, Call) {
    let text = |key: &str| call.args[key].as_str().map(str::to_owned);
    match kind {
        DoneKind::MacroRun(name) => (
            DoneKind::MacroAsk {
                name: name.clone(),
                session: text("session"),
            },
            call,
        ),
        DoneKind::CompareRun => {
            let filter = call.args["filter"]
                .as_array()
                .and_then(|f| f.first())
                .and_then(Value::as_str)
                .map(str::to_owned);
            let sessions: Vec<String> = text("sessions")
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let reference = text("reference");
            let args = load::compare_args(filter.as_deref(), &sessions, reference.as_deref(), true);
            (
                DoneKind::CompareDry {
                    sessions,
                    filter,
                    reference,
                },
                Call::new("authz.compare", args),
            )
        }
        other => (other.clone(), call),
    }
}

fn reread_sessions(app: &mut App) -> Cmd<Msg> {
    // The header's `session:` follows too.
    let header = crate::shell::session_state::refresh(app);
    Cmd::Batch(vec![read_sessions(app), header])
}

fn check_line(name: &str, envelope: &Envelope) -> String {
    let Ok(c) = teapot_api::registry::from_wire::<SessionCheck>(envelope.value.clone()) else {
        return format!("sessions check {name} · done");
    };
    let state = match (
        c.state.as_deref(),
        c.reason.as_deref(),
        c.matched.as_deref(),
    ) {
        (Some("logged-out"), _, Some(rule)) => format!("logged-out (the rule {rule} matched)"),
        (Some("unknown"), Some(why), _) => format!("unknown ({why})"),
        (Some(state), _, _) => state.to_owned(),
        (None, _, _) => "not sent (dry run)".to_owned(),
    };
    let status = |s: Option<u16>| s.map_or_else(|| "-".to_owned(), |s| s.to_string());
    let mut line = format!(
        "sessions check {} · {state} · probe {} as {} {}, as anon {} · {} units",
        c.name,
        c.url,
        c.name,
        status(c.session_status),
        status(c.anon_status),
        c.units
    );
    if let Some(proposed) = &c.proposed {
        let _ = write!(
            line,
            " · proposed rule: {proposed} (teapot sessions check {} --save writes it)",
            teapot_api::shell::word(&c.name)
        );
    }
    line
}

fn macro_line(run: &MacroRun) -> String {
    let done = run.steps.iter().filter(|s| s.outcome == "complete").count();
    let as_session = run
        .session
        .name
        .as_deref()
        .map_or_else(|| "with no session".to_owned(), |s| format!("as {s}"));
    let job = run.job.map_or_default(|j| format!(", job {j}"));
    format!(
        "macro {} · {} · {done} of {} steps done ({} units, {as_session}{job})",
        run.name,
        run.outcome,
        run.steps.len(),
        run.units
    )
}

// ---- actions ----------------------------------------------------------------

/// The footer's keys for `panel` (bn-3s58).
///
/// The keys of another panel and the redundant previous-panel key leave, and
/// the move group names only the directions the panel has (the matrix has
/// columns, the lists do not).
pub fn footer_for_panel(panel: Panel, keys: &mut Vec<crate::app::keymap::FooterKey>) {
    keys.retain(|k| match k.action {
        "sessions-view.prev-panel" => false,
        "sessions-view.check" | "sessions-view.use" | "sessions-view.resume" => {
            panel == Panel::Sessions
        }
        "sessions-view.compare" => panel != Panel::Macros,
        "sessions-view.surprising" => panel == Panel::Matrix,
        "sessions-view.run-macro" => panel == Panel::Macros,
        _ => true,
    });
    // Enter does one thing in each panel; the hint says which.
    for key in keys
        .iter_mut()
        .filter(|k| k.action == "sessions-view.enter")
    {
        key.hint = match panel {
            Panel::Sessions => "details",
            Panel::Matrix => "diff",
            Panel::Macros => "steps",
        };
    }
    if panel != Panel::Matrix {
        for key in keys.iter_mut().filter(|k| k.hint == "move") {
            key.chord = key.chord.replace(['←', '→'], "");
        }
    }
    // bn-3p7w: the reread key goes before the keys a narrow footer can lose
    // first (compare, the other views), so it shows at 120 columns; at 80
    // the panel's own note line carries it.
    if let Some(at) = keys.iter().position(|k| k.action == "sessions-view.reread") {
        let reread = keys.remove(at);
        // bn-cv13: on the Macros panel `r run` is the panel's own action and
        // outranks reread, which goes right after it.
        let after_run = keys
            .iter()
            .position(|k| k.action == "sessions-view.run-macro")
            .map(|at| at + 1);
        let before = keys
            .iter()
            .position(|k| {
                matches!(
                    k.action,
                    "sessions-view.compare"
                        | "sessions-view.surprising"
                        | "sessions-view.run-macro"
                        | "sessions-view.to-flows"
                        | "sessions-view.to-scripts"
                        | "sessions-view.to-sitemap"
                )
            })
            .unwrap_or(keys.len());
        keys.insert(after_run.unwrap_or(before), reread);
    }
}

/// `4`: shows the Sessions view (read at once the first time).
pub fn show(app: &mut App) -> Cmd<Msg> {
    app.focus_view(View::Sessions);
    if app.sessions.sessions.state.read || app.sessions.sessions.state.loading {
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

/// bn-3p7w: a command from the `:` line or the palette finished.
///
/// One that can change sessions or macros (every `sessions` and `macros`
/// command but `list` and `show`) has the view read again what it has read,
/// so it never shows a list from before the change (Ctrl-R is not needed). A part not
/// read yet is read when the view is first shown; a part being read is read
/// once more when that read lands.
pub fn command_done(app: &mut App, command: &str) -> Cmd<Msg> {
    let Some((group, verb)) = command.split_once('.') else {
        return Cmd::None;
    };
    if !matches!(group, "sessions" | "macros") || matches!(verb, "list" | "show") {
        return Cmd::None;
    }
    let mut cmds = Vec::new();
    // The header's `session:` follows a sessions command too.
    if group == "sessions" {
        cmds.push(crate::shell::session_state::refresh(app));
    }
    let v = &mut app.sessions;
    if v.sessions.state.loading {
        v.sessions.state.stale = true;
    } else if v.sessions.state.read {
        cmds.push(read_sessions(app));
    }
    let v = &mut app.sessions;
    if v.macros.state.loading {
        v.macros.state.stale = true;
    } else if v.macros.state.read {
        cmds.push(read_macros(app));
    }
    // A fresh matrix read drops the pages of any older one (generation).
    if app.sessions.matrix.state.read || app.sessions.matrix.state.loading {
        cmds.push(read_matrix(app));
    }
    Cmd::Batch(cmds)
}

/// Ctrl-R: reads everything again.
pub fn reread(app: &mut App) -> Cmd<Msg> {
    let header = crate::shell::session_state::refresh(app);
    Cmd::Batch(vec![read_all(app), header])
}

fn move_lists(app: &mut App, delta: isize) {
    let v = &mut app.sessions;
    match v.panel {
        Panel::Sessions => {
            let len = v.session_lines().len();
            v.sessions.list.move_by(delta, len);
        }
        Panel::Macros => {
            let len = v.macro_lines().len();
            v.macros.list.move_by(delta, len);
        }
        Panel::Matrix => {}
    }
}

/// Moves by `key` in the matrix, or by `delta` lines in a list.
fn navigate(app: &mut App, key: KeyCode, delta: isize) -> Cmd<Msg> {
    if app.sessions.panel == Panel::Matrix {
        let m = &mut app.sessions.matrix;
        let (rows, cols) = (m.rows.len(), m.sessions.len());
        m.grid.on_key(&Key::new(key), rows, cols);
        return follow_pages(app);
    }
    move_lists(app, delta);
    Cmd::None
}

fn list_page(app: &App) -> isize {
    let v = &app.sessions;
    let page = match v.panel {
        Panel::Sessions => v.sessions.list.page(),
        Panel::Macros => v.macros.list.page(),
        Panel::Matrix => 1,
    };
    isize::try_from(page).unwrap_or(1)
}

/// `j`, Down.
pub fn down(app: &mut App) -> Cmd<Msg> {
    navigate(app, KeyCode::Down, 1)
}

/// `k`, Up.
pub fn up(app: &mut App) -> Cmd<Msg> {
    navigate(app, KeyCode::Up, -1)
}

/// `h`, Left: the cell to the left (lists do not move).
pub fn left(app: &mut App) -> Cmd<Msg> {
    navigate(app, KeyCode::Left, 0)
}

/// `l`, Right: the cell to the right (lists do not move).
pub fn right(app: &mut App) -> Cmd<Msg> {
    navigate(app, KeyCode::Right, 0)
}

/// `PageDown`.
pub fn page_down(app: &mut App) -> Cmd<Msg> {
    let page = list_page(app);
    navigate(app, KeyCode::PageDown, page)
}

/// `PageUp`.
pub fn page_up(app: &mut App) -> Cmd<Msg> {
    let page = list_page(app);
    navigate(app, KeyCode::PageUp, -page)
}

/// Home, `g g`.
pub fn first(app: &mut App) -> Cmd<Msg> {
    navigate(app, KeyCode::Home, isize::MIN / 2)
}

/// End, `G`.
pub fn last(app: &mut App) -> Cmd<Msg> {
    navigate(app, KeyCode::End, isize::MAX / 2)
}

/// Tab: the next panel.
pub const fn next_panel(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.sessions;
    v.panel = Panel::ALL[(v.panel.index() + 1) % Panel::ALL.len()];
    Cmd::None
}

/// Shift-Tab: the previous panel.
pub const fn prev_panel(app: &mut App) -> Cmd<Msg> {
    let v = &mut app.sessions;
    v.panel = Panel::ALL[(v.panel.index() + Panel::ALL.len() - 1) % Panel::ALL.len()];
    Cmd::None
}

/// Enter: see the module docs.
pub fn enter(app: &mut App) -> Cmd<Msg> {
    match app.sessions.panel {
        Panel::Sessions => enter_session(app),
        Panel::Matrix => enter_cell(app),
        Panel::Macros => enter_macro(app),
    }
}

fn enter_session(app: &mut App) -> Cmd<Msg> {
    match app.sessions.selected_session_line() {
        None => Cmd::None,
        Some(SessionLine::Evidence(_, id)) => open_flow(app, id),
        Some(line) => {
            let i = line.session();
            let name = app.sessions.sessions.items[i].row.name.clone();
            let flipped = &mut app.sessions.sessions.flipped;
            if !flipped.remove(&name) {
                flipped.insert(name);
            }
            // The selection goes back to the session's own line.
            let lines = app.sessions.session_lines();
            if let Some(at) = lines.iter().position(|l| *l == SessionLine::Session(i)) {
                app.sessions.sessions.list.selected = at;
            }
            Cmd::None
        }
    }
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
            app.sessions.pending_open = Some(id);
            cmd
        }
        Err(e) => {
            app.toast(Level::Error, &format!("filter: {e}"));
            Cmd::None
        }
    }
}

fn enter_cell(app: &mut App) -> Cmd<Msg> {
    let pos = app.sessions.matrix.grid.selected();
    let Some((row, cell)) = app.sessions.cell_at(pos) else {
        app.show_result(Role::Warning, "There is no cell to open");
        return Cmd::None;
    };
    // The two ids the model gives: the first reference and the candidate.
    if let (Some(&reference), Some(candidate)) = (cell.references.first(), cell.candidate) {
        return crate::overlays::diff::open_pair(app, reference, candidate);
    }
    let why = draw::no_diff(row, cell);
    app.show_result(Role::Warning, &why);
    Cmd::None
}

fn enter_macro(app: &mut App) -> Cmd<Msg> {
    let Some(row) = app.sessions.selected_macro() else {
        return Cmd::None;
    };
    let name = row.name.clone();
    let i = app
        .sessions
        .macros
        .rows
        .iter()
        .position(|r| r.name == name)
        .unwrap_or(0);
    let m = &mut app.sessions.macros;
    if m.open.as_deref() == Some(name.as_str()) {
        m.open = None;
        let lines = app.sessions.macro_lines();
        if let Some(at) = lines.iter().position(|l| *l == MacroLine::Macro(i)) {
            app.sessions.macros.list.selected = at;
        }
        return Cmd::None;
    }
    m.open = Some(name.clone());
    let lines = app.sessions.macro_lines();
    if let Some(at) = lines.iter().position(|l| *l == MacroLine::Macro(i)) {
        app.sessions.macros.list.selected = at;
    }
    // Read again each time it opens: the file may have changed.
    app.sessions.macros.steps.remove(&name);
    read_steps(app, name)
}

/// The session the keys act on, or a word on the status line.
fn chosen_session(app: &mut App) -> Option<SessionItem> {
    if app.sessions.panel != Panel::Sessions {
        app.show_result(
            Role::Warning,
            "Select a session in the Sessions panel (Tab) first",
        );
        return None;
    }
    let item = app.sessions.selected_item().cloned();
    if item.is_none() {
        app.show_result(Role::Warning, "There is no session to act on");
    }
    item
}

/// `c`: `sessions check NAME`.
pub fn check(app: &mut App) -> Cmd<Msg> {
    let Some(item) = chosen_session(app) else {
        return Cmd::None;
    };
    let name = item.row.name;
    app.show_result(Role::Muted, &format!("sessions check {name} · probing…"));
    let call = Call::new("sessions.check", json!({ "name": name }));
    send(app, DoneKind::Check(name), "sessions.check", call)
}

/// `u`: `sessions use NAME`.
pub fn use_default(app: &mut App) -> Cmd<Msg> {
    let Some(item) = chosen_session(app) else {
        return Cmd::None;
    };
    let name = item.row.name;
    if item.row.default {
        app.show_result(
            Role::Muted,
            &format!("{name} is already the default session"),
        );
        return Cmd::None;
    }
    let call = Call::new("sessions.use", json!({ "name": name }));
    send(app, DoneKind::Use(name), "sessions.use", call)
}

/// `R`: asks, then `sessions resume NAME`.
pub fn resume(app: &mut App) -> Cmd<Msg> {
    let Some(item) = chosen_session(app) else {
        return Cmd::None;
    };
    let name = item.row.name.clone();
    if item.row.state != "paused" {
        app.show_result(
            Role::Muted,
            &format!("session {name} is not paused: nothing to resume"),
        );
        return Cmd::None;
    }
    let question = draw::resume_question(&item);
    // The prompt owns what its yes sends (bn-e3up).
    app.confirm_then(
        "Resume session",
        question,
        ("Resume", "Cancel"),
        move |app| {
            let call = Call::new("sessions.resume", json!({ "name": name })).confirmed();
            send(app, DoneKind::Resume(name), "sessions.resume", call)
        },
    );
    Cmd::None
}

/// `a`: the sessions dialog of `authz compare`.
pub fn compare(app: &mut App) -> Cmd<Msg> {
    if let Some(dialog) = compare_dialog(app, None) {
        app.open(dialog);
    }
    Cmd::None
}

/// The compare dialog over the sessions read; `chosen`: the sessions that
/// start chosen (`None`: every one that is not paused, at most eight).
fn compare_dialog(app: &mut App, chosen: Option<&[String]>) -> Option<dialog::CompareDialog> {
    if !app.sessions.sessions.state.read {
        app.show_result(Role::Muted, "The sessions are still being read");
        return None;
    }
    let mut choices: Vec<Choice> = app
        .sessions
        .sessions
        .items
        .iter()
        .map(|i| {
            let paused = i.row.state == "paused";
            Choice {
                name: i.row.name.clone(),
                note: paused.then(|| "paused: its cells are skipped".to_owned()),
                on: chosen.map_or(!paused, |c| c.contains(&i.row.name)),
            }
        })
        .collect();
    choices.push(Choice {
        name: "anon".to_owned(),
        note: Some("no credentials".to_owned()),
        on: chosen.is_none_or(|c| c.iter().any(|n| n == "anon")),
    });
    // At most eight start chosen; anon is one of them.
    let mut on = 0;
    let last = choices.len() - 1;
    for (i, c) in choices.iter_mut().enumerate() {
        if c.on && (on < teapot_api::commands::authz_compare::MAX_SESSIONS - 1 || i == last) {
            on += 1;
        } else {
            c.on = false;
        }
    }
    // bn-2g1x: the stored sessions that are not paused can be the reference.
    let references: Vec<String> = app
        .sessions
        .sessions
        .items
        .iter()
        .filter(|i| i.row.state != "paused")
        .map(|i| i.row.name.clone())
        .collect();
    let filter = app.effective_filter();
    let words = draw::filter_words(filter.as_deref());
    Some(dialog::CompareDialog::new(
        choices,
        references,
        words,
        Arc::clone(&app.sessions.inbox),
    ))
}

/// The compare dialog's Enter: the dry run.
pub fn compare_chosen(app: &mut App) -> Cmd<Msg> {
    let Some((sessions, reference)) = lock(&app.sessions.inbox).chosen.take() else {
        return Cmd::None;
    };
    let filter = app.effective_filter();
    let args = load::compare_args(filter.as_deref(), &sessions, reference.as_deref(), true);
    app.show_result(Role::Muted, "authz compare: counting the requests…");
    send(
        app,
        DoneKind::CompareDry {
            sessions,
            filter,
            reference,
        },
        "authz.compare",
        Call::new("authz.compare", args),
    )
}

fn ask_compare(
    app: &mut App,
    sessions: Vec<String>,
    filter: Option<String>,
    reference: Option<String>,
    plan: &AuthzCompared,
) {
    if plan.flows == 0 {
        // bn-2g1x: why nothing would be sent, and the fix.
        let stored = app
            .sessions
            .sessions
            .items
            .iter()
            .find(|i| i.row.state != "paused")
            .map(|i| i.row.name.clone());
        app.show_result(
            Role::Warning,
            &draw::nothing_to_compare(plan, filter.is_some(), stored.as_deref()),
        );
        // The fix is in the dialog: it opens again, saying why, with a
        // stored session as the reference.
        if plan.matched > 0
            && plan.skipped_no_reference > 0
            && plan.reference.is_none()
            && let Some(dialog) = compare_dialog(app, Some(&sessions))
        {
            let note = draw::no_reference_note(plan, stored.as_deref());
            app.open(dialog.again(note, stored.as_deref()));
        }
        return;
    }
    let question = draw::compare_question(&sessions, filter.as_deref(), plan);
    app.show_result(
        Role::Muted,
        "authz compare: counted; nothing is sent before the yes",
    );
    app.confirm_then(
        "Compare as other sessions",
        question,
        ("Compare", "Cancel"),
        move |app| {
            let args =
                load::compare_args(filter.as_deref(), &sessions, reference.as_deref(), false);
            send(
                app,
                DoneKind::CompareRun,
                "authz.compare",
                Call::new("authz.compare", args).confirmed(),
            )
        },
    );
}

fn compare_started(app: &mut App, run: &AuthzCompared) -> Cmd<Msg> {
    let Some(job) = run.job else {
        app.show_result(Role::Success, &format!("authz compare: {}", run.state));
        return read_matrix(app);
    };
    if !app.sessions.jobs.contains(&job) {
        app.sessions.jobs.push(job);
    }
    app.sessions.job_wait = Duration::ZERO;
    app.show_result(
        Role::Success,
        &format!(
            "authz compare started as job {job}: {} flows, {} requests; the matrix is read \
             again when it ends",
            run.flows, run.units
        ),
    );
    Cmd::None
}

/// `r`: asks the engine what a run of the selected macro does, then asks.
pub fn run_macro(app: &mut App) -> Cmd<Msg> {
    if app.sessions.panel != Panel::Macros {
        app.show_result(
            Role::Warning,
            "Select a macro in the Macros panel (Tab) to run it",
        );
        return Cmd::None;
    }
    let Some(row) = app.sessions.selected_macro().cloned() else {
        app.show_result(Role::Warning, "There is no macro to run");
        return Cmd::None;
    };
    if row.status == teapot_api::commands::macros::BROKEN {
        app.show_result(
            Role::Warning,
            &format!(
                "macro {} cannot be read ({}); fix its file first",
                row.name,
                row.reason.as_deref().unwrap_or("broken")
            ),
        );
        return Cmd::None;
    }
    // bn-29ty: which session it is sent as is the person's choice: the dialog
    // starts on the session the macro logs in, else the default, else none.
    let login = app.sessions.login_session(&row.name).map(str::to_owned);
    let default = app.sessions.default_session().map(str::to_owned);
    let mut choices: Vec<Choice> = app
        .sessions
        .sessions
        .items
        .iter()
        .map(|i| {
            let n = &i.row.name;
            let note = if login.as_deref() == Some(n) {
                Some("the session this macro logs in".to_owned())
            } else if default.as_deref() == Some(n) {
                Some("the default session".to_owned())
            } else if i.row.state == "paused" {
                Some("paused".to_owned())
            } else {
                None
            };
            Choice {
                name: n.clone(),
                note,
                on: false,
            }
        })
        .collect();
    choices.push(Choice {
        name: "anon".to_owned(),
        note: Some("no credentials".to_owned()),
        on: false,
    });
    choices.push(Choice {
        name: "none".to_owned(),
        note: Some("no session".to_owned()),
        on: false,
    });
    let start = login
        .or(default)
        .and_then(|n| choices.iter().position(|c| c.name == n))
        .unwrap_or(choices.len() - 1);
    app.sessions.pending = Some(Pending::MacroPick(row.name.clone()));
    app.open(dialog::MacroAsDialog::new(
        row.name,
        choices,
        start,
        Arc::clone(&app.sessions.inbox),
    ));
    Cmd::None
}

/// The macro dialog's Enter: asks the engine what a run as the chosen
/// session sends (an unconfirmed `macros run`, which sends nothing).
pub fn macro_as_chosen(app: &mut App) -> Cmd<Msg> {
    let Some(session) = lock(&app.sessions.inbox).macro_as.take() else {
        return Cmd::None;
    };
    let Some(Pending::MacroPick(name)) = app.sessions.pending.take() else {
        return Cmd::None;
    };
    let args = json!({ "name": name, "session": session });
    // Unconfirmed: the registry answers with the run's own words, which the
    // confirm shows.
    send(
        app,
        DoneKind::MacroAsk {
            name,
            session: Some(session),
        },
        "macros.run",
        Call::new("macros.run", args),
    )
}

fn ask_macro(app: &mut App, name: String, session: Option<String>, error: &CommandError) {
    let detail = error
        .advice()
        .iter()
        .find(|a| a.kind == WILL_DO)
        .map_or_else(|| error.message().to_owned(), |a| a.message.clone());
    let as_session = match session.as_deref() {
        Some("anon") => "as anon (no credentials)".to_owned(),
        Some("none") | None => "with no session".to_owned(),
        Some(s) => {
            let note = if app.sessions.default_session() == Some(s) {
                " (the default session)"
            } else if app.sessions.login_session(&name) == Some(s) {
                " (the session it logs in)"
            } else {
                ""
            };
            format!("as {s}{note}")
        }
    };
    let question = draw::macro_question(&name, &as_session, &detail);
    app.confirm_then("Run macro", question, ("Run", "Cancel"), move |app| {
        let mut args = json!({ "name": name });
        if let Some(s) = &session {
            args["session"] = json!(s);
        }
        app.show_result(Role::Muted, &format!("macros run {name} · running…"));
        send(
            app,
            DoneKind::MacroRun(name),
            "macros.run",
            Call::new("macros.run", args).confirmed(),
        )
    });
}

/// `s`: the surprising rows only, or every row.
pub fn toggle_surprising(app: &mut App) -> Cmd<Msg> {
    let m = &mut app.sessions.matrix;
    m.surprising_only = !m.surprising_only;
    if app.sessions.panel != Panel::Matrix {
        app.sessions.panel = Panel::Matrix;
    }
    read_matrix(app)
}
