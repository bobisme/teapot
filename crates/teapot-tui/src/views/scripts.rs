//! The Scripts view (plan 10.1; bn-1904).
//!
//! One row per script: name, where it is from, its state (`running`,
//! `error`, `untrusted`, `overridden`, `not-loaded`), its hooks and commands
//! and its last error. Under the table the selected script is described: its
//! file, the hooks and commands it registered, the full error with file and
//! line, and, for an untrusted script, the exact command that trusts it.
//!
//! # Keys (context `scripts`)
//!
//! | Key | Does |
//! |---|---|
//! | `2` (in Flows) / `1` | show the Scripts view / the Flows view |
//! | `j` `k`, arrows | move the selection |
//! | `r` | `scripts reload` (the registry command: the policy lock and the audit log see it) |
//! | `t` | show the trust command of the selected untrusted script |
//!
//! **Trust is not done here.** Approving a script is a typed confirmation in
//! a terminal (`teapot scripts trust NAME`). The view shows the exact command
//! and never runs it.
//!
//! # Where the data comes from
//!
//! The TUI is a separate process from the engine: it knows scripts and script
//! commands only through `scripts list` and `commands list`, read through the
//! command client on a worker, never from engine internals. The only engine
//! events a TUI sees are the flow stream's, so `ScriptsChanged` is followed by
//! reading `scripts list` every [`POLL_EVERY`] (a cheap read) and, when the
//! generation of the loaded set moved, `commands list` too. A reload that
//! finishes here reads at once. A reply that was started before a reload is
//! dropped by its epoch and read again, so the table never shows the old set
//! after the new one.
//!
//! # Script commands in the palette
//!
//! The commands `commands list` returns are described with the registry's own
//! [`CommandInfo`](teapot_api::registry::CommandInfo) and added to the
//! catalog the `:` line and the palette read ([`App::catalog`]). So the
//! palette lists them (category `script`), the line completes their arguments
//! and shows their usage from the declaration, a level 2 command asks first
//! like a built-in, and the result opens in the result overlay. After a
//! reload that removes a command it is gone from the next palette opened.
//!
//! # A Lua host problem (bn-240q)
//!
//! When the engine replaced a stuck Lua state, or turned Lua off after too
//! many, `scripts list` carries a `lua-host` advice. The view shows it on its
//! top line, in the warning colour, escaped, above the table.
//!
//! # A script that was disabled
//!
//! A script that was `running` at one read and is `untrusted` (or failed with
//! no previous revision to keep running) at the next raises one toast; the
//! text of the script's own error is escaped.
//!
//! Escaping: everything a script supplies (name, hooks, error text) is shown
//! with control characters as `\u{..}` escapes, as for captured data.
//!
//! Owner: bn-1904.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use serde_json::json;
use teapot_api::commands::script_commands::{LIST, ScriptCommand, infos};
use teapot_api::commands::scripts::{ScriptRow, state};
use teapot_api::registry::argv::Catalog;

use crate::app::actions::{ActionId, CommandDone};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::overlays::command_line;
use crate::render_backend::cols::{display_cols, prefix};
use crate::render_backend::{
    Cmd, Event, Handled, Key, KeyCode, Line, Modal, MouseButton, MouseKind, Rect, Role, Span,
    Style, Surface, Wrap,
};
use crate::shell::toasts::{Level, escape};

/// The action that takes in a finished read.
pub const REFRESHED: ActionId = "scripts.refreshed";

/// The action that reloads the scripts (the registry command of that name).
pub const RELOAD: ActionId = "scripts.reload";

/// The hit target of a row (the index is the row's place in the list).
pub const ROW: &str = "scripts.row";

/// How often the engine's scripts are read again.
pub const POLL_EVERY: Duration = Duration::from_secs(2);

/// Most rows kept; a project with more shows the first ones.
const MAX_ROWS: usize = 500;

/// Rows of the detail pane under the table.
const DETAIL_ROWS: u16 = 8;

/// What the commands the Scripts view prints carry to reach the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintedFlag {
    /// ` --project <dir>`, as the one printed-command rule
    /// (`teapot::printed::project_flag`, bn-20av) decided for this run.
    Project(String),
    /// bn-1n7m: the engine is on `dest` (`teapot --remote`), its project in
    /// `dir`.
    Remote {
        /// The SSH destination.
        dest: String,
        /// The remote `--project`, if one was given.
        dir: Option<String>,
    },
}

/// The command that trusts `row`, to type in a terminal.
///
/// It is the engine's `fix` (else built from the name), as given, with
/// `flag`'s ` --project <dir>` unless the command already names a project.
/// bn-1n7m: under [`PrintedFlag::Remote`] the engine's `fix` is the remote
/// host's text and is not used: the command is built from the row's name,
/// every word quoted by `teapot_api::shell`.
#[must_use]
pub fn trust_command(row: &ScriptRow, flag: Option<&PrintedFlag>) -> String {
    let flag = match flag {
        Some(PrintedFlag::Remote { dest, dir }) => {
            return teapot_api::shell::remote_line(
                &["scripts", "trust", &row.name],
                dest,
                dir.as_deref(),
            );
        }
        Some(PrintedFlag::Project(flag)) => Some(flag.as_str()),
        None => None,
    };
    let mut text = row
        .fix
        .as_deref()
        .filter(|f| f.starts_with("teapot scripts "))
        .map_or_else(
            || {
                format!(
                    "teapot scripts trust {}",
                    teapot_api::shell::word(&row.name)
                )
            },
            str::to_owned,
        );
    if let Some(flag) = flag
        && !text.contains("--project")
    {
        text.push_str(flag);
    }
    text
}

/// The advice of `scripts list` that says what is wrong with the Lua host
/// (bn-240q).
pub const HOST_ADVICE: &str = "lua-host";

/// What one read brought. `None` for what was not asked or failed.
#[derive(Debug)]
struct Arrival {
    epoch: u64,
    rows: Result<Vec<ScriptRow>, String>,
    /// The `lua-host` advice of the read, if any.
    host: Option<String>,
    /// `Some` when `commands list` was read.
    commands: Option<Result<Vec<ScriptCommand>, String>>,
}

/// The generation of a loaded set; `None` inside when nothing is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Generation(Option<u64>);

#[derive(Debug, Default)]
struct State {
    rows: Vec<ScriptRow>,
    /// Why the rows could not be read (no engine, a refusal).
    problem: Option<String>,
    /// What is wrong with the Lua host (bn-240q), from the last read.
    host: Option<String>,
    /// Whether a read has finished.
    read: bool,
    commands: Vec<ScriptCommand>,
    /// What the printed commands carry, if anything (decided by
    /// `teapot::printed::project_flag`, bn-20av and bn-2e30; bn-1n7m
    /// `--remote`).
    project: Option<PrintedFlag>,
    /// The catalog with the script commands; `None` means the built-ins.
    catalog: Option<Arc<Catalog>>,
    /// The generation of the set `commands` come from; the outer `None` is
    /// "never read".
    commands_generation: Option<Generation>,
    selected: usize,
    selected_name: Option<String>,
    polling: bool,
    since_poll: Option<Duration>,
    every: Option<Duration>,
    /// Bumped by a reload: a read that began before it is dropped.
    epoch: u64,
    inbox: Option<Arrival>,
}

/// What the Scripts view knows. Cloning gives another handle to the same
/// state.
#[derive(Debug, Clone, Default)]
pub struct ScriptsHandle(Arc<Mutex<State>>);

impl ScriptsHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The scripts as last read.
    #[must_use]
    pub fn rows(&self) -> Vec<ScriptRow> {
        self.lock().rows.clone()
    }

    /// What is wrong with the Lua host, as the last read said (bn-240q).
    #[must_use]
    pub fn host_problem(&self) -> Option<String> {
        self.lock().host.clone()
    }

    /// The script commands as last read.
    #[must_use]
    pub fn commands(&self) -> Vec<ScriptCommand> {
        self.lock().commands.clone()
    }

    /// Sets the directory printed commands name with `--project` (bn-2e30).
    pub fn set_project(&self, project: Option<String>) {
        self.lock().project = project.map(PrintedFlag::Project);
    }

    /// bn-1n7m: the engine is on `dest` (`teapot --remote`): printed
    /// commands carry `--remote DEST [--project DIR]`.
    pub fn set_remote(&self, dest: String, dir: Option<String>) {
        self.lock().project = Some(PrintedFlag::Remote { dest, dir });
    }

    /// The selected row's index.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.lock().selected
    }

    /// Sets the period of the slow read (default [`POLL_EVERY`]); for tests.
    pub fn set_poll_every(&self, every: Duration) {
        self.lock().every = Some(every);
    }
}

/// The built-in commands as a shared catalog, built once.
fn builtin() -> Arc<Catalog> {
    static BUILTIN: OnceLock<Arc<Catalog>> = OnceLock::new();
    BUILTIN
        .get_or_init(|| Arc::new(command_line::catalog().clone()))
        .clone()
}

impl App {
    /// The Scripts view's state.
    #[must_use]
    pub const fn scripts(&self) -> &ScriptsHandle {
        &self.scripts
    }

    /// The catalog the `:` line and the palette use: the built-in commands
    /// and the script commands the engine listed at the last read.
    #[must_use]
    pub fn catalog(&self) -> Arc<Catalog> {
        self.scripts.lock().catalog.clone().unwrap_or_else(builtin)
    }
}

/// Starts a read of the scripts (and their commands when the set changed),
/// unless one runs. `force` reads `commands list` whatever the generation.
pub fn refresh(app: &App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        {
            let mut s = app.scripts.lock();
            s.problem = Some("no engine is connected".to_owned());
            s.read = true;
        }
        return Cmd::None;
    };
    let (epoch, known) = {
        let mut s = app.scripts.lock();
        s.since_poll = Some(Duration::ZERO);
        if s.polling {
            return Cmd::None;
        }
        s.polling = true;
        (s.epoch, s.commands_generation)
    };
    let handle = app.scripts.clone();
    Cmd::task(move || {
        let list = read_envelope(&client, "scripts.list");
        let host = list.as_ref().ok().and_then(|envelope| {
            envelope
                .advice
                .iter()
                .find(|a| a.kind == HOST_ADVICE)
                .map(|a| a.message.clone())
        });
        let rows = list.map(|envelope| envelope.value).and_then(rows_of);
        let generation = rows
            .as_ref()
            .ok()
            .map(|rows| Generation(rows.iter().filter_map(|r| r.generation).max()));
        let commands = match (&rows, generation) {
            (Ok(_), Some(generation)) if known != Some(generation) => {
                Some(read(&client, LIST).and_then(commands_of))
            }
            // The engine went away: the commands went with it.
            (Err(_), _) if known.is_some() => Some(Ok(Vec::new())),
            _ => None,
        };
        handle.lock().inbox = Some(Arrival {
            epoch,
            rows,
            host,
            commands,
        });
        Msg::Action(REFRESHED)
    })
}

fn read(
    client: &crate::app::client::SharedClient,
    command: &str,
) -> Result<serde_json::Value, String> {
    read_envelope(client, command).map(|envelope| envelope.value)
}

fn read_envelope(
    client: &crate::app::client::SharedClient,
    command: &str,
) -> Result<teapot_api::registry::Envelope, String> {
    client
        .call(&Call::new(command, json!({})))
        .map_err(|e| e.message().to_owned())
}

fn rows_of(value: serde_json::Value) -> Result<Vec<ScriptRow>, String> {
    teapot_api::registry::from_wire(value)
        .map_err(|e| format!("scripts list: unexpected reply: {e}"))
}

fn commands_of(value: serde_json::Value) -> Result<Vec<ScriptCommand>, String> {
    teapot_api::registry::from_wire(value)
        .map_err(|e| format!("commands list: unexpected reply: {e}"))
}

/// The tick: the first read at once, then every [`POLL_EVERY`].
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    let mut s = app.scripts.lock();
    let since = s.since_poll.map(|since| since.saturating_add(dt));
    if since.is_some() {
        s.since_poll = since;
    }
    let due = since.is_none_or(|since| since >= s.every.unwrap_or(POLL_EVERY) && !s.polling);
    drop(s);
    if due { refresh(app) } else { Cmd::None }
}

/// [`REFRESHED`]: takes in what the read brought.
pub fn refreshed(app: &mut App) -> Cmd<Msg> {
    let mut toasts: Vec<(String, Option<String>)> = Vec::new();
    let again = {
        let mut s = app.scripts.lock();
        s.polling = false;
        let Some(arrival) = s.inbox.take() else {
            return Cmd::None;
        };
        let current = arrival.epoch == s.epoch;
        if current {
            apply(&mut s, arrival, &mut toasts);
        } else {
            // Started before a reload: what it read may be the old set.
            s.since_poll = None;
        }
        drop(s);
        !current
    };
    for (text, path) in toasts {
        app.toast_with_path(Level::Error, &text, path.as_deref());
    }
    if again { refresh(app) } else { Cmd::None }
}

fn apply(s: &mut State, arrival: Arrival, toasts: &mut Vec<(String, Option<String>)>) {
    s.read = true;
    s.host = arrival.host;
    match arrival.rows {
        Ok(mut rows) => {
            rows.truncate(MAX_ROWS);
            s.problem = None;
            if s.read && !s.rows.is_empty() {
                for row in &rows {
                    if let Some(before) = s.rows.iter().find(|b| b.name == row.name)
                        && was_disabled(before, row)
                    {
                        toasts.push((disabled_text(row, s.project.as_ref()), row.file.clone()));
                    }
                }
            }
            s.rows = rows;
        }
        Err(why) => {
            s.problem = Some(why);
            s.rows.clear();
        }
    }
    if let Some(commands) = arrival.commands {
        if let Ok(list) = commands {
            s.commands_generation =
                Some(Generation(s.rows.iter().filter_map(|r| r.generation).max()));
            s.commands = list;
        } else {
            s.commands_generation = None;
            s.commands.clear();
        }
        s.catalog = catalog_of(&s.commands);
    }
    // Keep the selection on the same script.
    if let Some(name) = s.selected_name.clone()
        && let Some(at) = s.rows.iter().position(|r| r.name == name)
    {
        s.selected = at;
    }
    s.selected = s.selected.min(s.rows.len().saturating_sub(1));
    s.selected_name = s.rows.get(s.selected).map(|r| r.name.clone());
}

/// The catalog with `commands` added; `None` when there are none (the
/// built-ins) or the catalog cannot be built.
fn catalog_of(commands: &[ScriptCommand]) -> Option<Arc<Catalog>> {
    if commands.is_empty() {
        return None;
    }
    let taken = builtin();
    let extra = infos(commands, &|name| taken.get(name).is_some());
    match command_line::catalog_with(extra) {
        Ok(catalog) => Some(Arc::new(catalog)),
        Err(e) => {
            tracing::warn!("script commands are not listed: {e}");
            None
        }
    }
}

/// Did `row` stop running since `before` for a reason of its own: its file
/// changed since it was trusted, or it failed with no revision to fall back
/// on?
fn was_disabled(before: &ScriptRow, row: &ScriptRow) -> bool {
    before.state == state::RUNNING
        && (row.state == state::UNTRUSTED
            || row.state == state::DISABLED
            || (row.state == state::ERROR && !row.previous_running))
}

/// The row's error as a reason: the engine's error starts with the script's
/// full path (`/home/u/s/a.lua:5: boom`); that path goes last in the toast
/// (it is the toast's `path`), so here it reads `line 5: boom` (bn-2m82).
fn error_reason(row: &ScriptRow) -> String {
    let Some(error) = row.error.as_deref() else {
        return "it failed".to_owned();
    };
    let rest = row
        .file
        .as_deref()
        .and_then(|file| error.strip_prefix(file))
        .and_then(|rest| rest.strip_prefix(':'));
    let Some(rest) = rest else {
        return error.to_owned();
    };
    match rest.split_once(": ") {
        Some((line, why)) if !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()) => {
            format!("line {line}: {why}")
        }
        _ => rest.to_owned(),
    }
}

fn disabled_text(row: &ScriptRow, project: Option<&PrintedFlag>) -> String {
    let why = if row.state == state::UNTRUSTED {
        "its file changed since it was trusted".to_owned()
    } else {
        error_reason(row)
    };
    let mut text = format!("script {} was disabled: {why}", row.name);
    if row.state == state::UNTRUSTED {
        let _ = write!(text, " - run: {}", trust_command(row, project));
    } else if row.state == state::DISABLED {
        // After repeated hook failures (bn-30oe): fix the script, then reload.
        let _ = write!(
            text,
            " - run: {}",
            row.fix.as_deref().unwrap_or("teapot scripts reload")
        );
    }
    text
}

/// A command finished: a reload reads the set at once, and what an old read
/// brought is dropped.
pub(crate) fn on_done(app: &App, done: &CommandDone) -> Option<Cmd<Msg>> {
    if done.action != RELOAD || done.result.is_err() {
        return None;
    }
    {
        let mut s = app.scripts.lock();
        s.epoch += 1;
        // The reload changed the set: read the commands again too.
        s.commands_generation = None;
    }
    // A read in flight is dropped when it arrives; read now regardless.
    app.scripts.lock().polling = false;
    Some(refresh(app))
}

// Focus.

/// `2`: shows the Scripts view.
pub fn show(app: &mut App) -> Cmd<Msg> {
    app.focus_view(super::View::Scripts);
    refresh(app)
}

/// `1`: shows the Flows view.
pub fn show_flows(app: &mut App) -> Cmd<Msg> {
    app.focus_view(super::View::Flows);
    Cmd::None
}

// Selection.

fn move_by(app: &App, delta: isize) -> Cmd<Msg> {
    let mut s = app.scripts.lock();
    let last = s.rows.len().saturating_sub(1);
    s.selected = s.selected.saturating_add_signed(delta).min(last);
    s.selected_name = s.rows.get(s.selected).map(|r| r.name.clone());
    drop(s);
    Cmd::None
}

/// `j`, Down.
pub fn down(app: &mut App) -> Cmd<Msg> {
    move_by(app, 1)
}

/// `k`, Up.
pub fn up(app: &mut App) -> Cmd<Msg> {
    move_by(app, -1)
}

/// `t`: shows the command that trusts the selected script, when it needs
/// trusting. It never runs it: trust is a typed confirmation in a terminal.
pub fn show_trust(app: &mut App) -> Cmd<Msg> {
    let (row, project) = {
        let s = app.scripts.lock();
        (s.rows.get(s.selected).cloned(), s.project.clone())
    };
    match row {
        None => app.toast(Level::Info, "There is no script to trust"),
        Some(row) if row.state == state::UNTRUSTED => {
            app.open(TrustInfo::new(&row, project.as_ref()));
        }
        Some(row) => app.toast(
            Level::Info,
            &format!("{} is {}: there is nothing to trust", row.name, row.state),
        ),
    }
    Cmd::None
}

/// The trust command in a box, to read and copy from a terminal.
struct TrustInfo {
    lines: Vec<(String, Role)>,
}

impl TrustInfo {
    fn new(row: &ScriptRow, project: Option<&PrintedFlag>) -> Self {
        let mut lines = vec![
            (
                format!("{} is not approved, so none of it runs.", escape(&row.name)),
                Role::Text,
            ),
            (String::new(), Role::Text),
            (
                "Read the script, then trust it in a terminal:".to_owned(),
                Role::Text,
            ),
            (
                format!("  {}", escape(&trust_command(row, project))),
                Role::Accent,
            ),
            (String::new(), Role::Text),
            (
                "It asks you to type a confirmation; the TUI does not trust for you.".to_owned(),
                Role::Muted,
            ),
        ];
        if let Some(file) = &row.file {
            lines.insert(2, (format!("File: {}", escape(file)), Role::Muted));
        }
        Self { lines }
    }
}

impl Modal<Msg> for TrustInfo {
    fn name(&self) -> &'static str {
        "scripts.trust"
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(Key {
                code: KeyCode::Esc | KeyCode::Enter,
                ..
            }) => Handled::Close,
            Event::Key(key) if key.typed() == Some('q') => Handled::Close,
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = 78.min(screen.width.saturating_sub(4)).max(20);
        let height = u16::try_from(self.lines.len() + 4).unwrap_or(10);
        let area = screen.centered(width, height.min(screen.height));
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, " trust a script ", Style::new());
        let text = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        let lines: Vec<Line<'_>> = self
            .lines
            .iter()
            .map(|(l, role)| Line::from_spans([Span::role(l.as_str(), *role)]))
            .collect();
        surface.text(text, &lines, Wrap::Word);
        let row = inner.row(inner.height.saturating_sub(1));
        surface.line(
            row,
            &Line::from_spans([Span::role(" Esc close", Role::Muted)]),
        );
    }
}

// Mouse.

/// A click on a row selects it.
pub(crate) fn on_mouse(app: &App, mouse: &crate::render_backend::Mouse) -> Cmd<Msg> {
    if mouse.kind == MouseKind::Down(MouseButton::Left)
        && let Some(hit) = mouse.hit
        && hit.target == ROW
    {
        let mut s = app.scripts.lock();
        if hit.index < s.rows.len() {
            s.selected = hit.index;
            s.selected_name = s.rows.get(hit.index).map(|r| r.name.clone());
        }
    }
    Cmd::None
}

// Drawing.

/// `text` escaped, cut to `width` columns (with `…`) and padded to it. The
/// cut is between grapheme clusters, in columns (bn-y6tby).
fn fit(text: &str, width: usize) -> String {
    let text = escape(text);
    let total = display_cols(&text);
    let room = if total > width {
        width.saturating_sub(1)
    } else {
        width
    };
    let (end, cols) = prefix(&text, room);
    // `prefix` keeps one cluster at least: none when that one is too wide.
    let (kept, mut used) = if cols > room {
        ("", 0)
    } else {
        (&text[..end], cols)
    };
    let mut out = kept.to_owned();
    if total > width {
        out.push('…');
        used += 1;
    }
    out.push_str(&" ".repeat(width.saturating_sub(used)));
    out
}

fn role_of(state: &str) -> Role {
    match state {
        state::RUNNING => Role::Success,
        state::ERROR => Role::Error,
        state::UNTRUSTED | state::DISABLED => Role::Warning,
        _ => Role::Muted,
    }
}

impl App {
    /// Draws the Scripts view in `area`.
    pub fn draw_scripts(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let (rows, problem, read, selected, host, project) = {
            let s = self.scripts.lock();
            (
                s.rows.clone(),
                s.problem.clone(),
                s.read,
                s.selected,
                s.host.clone(),
                s.project.clone(),
            )
        };
        if area.height < 3 || area.width < 20 {
            return;
        }
        // bn-240q: the Lua host's problem on the top line.
        let area = match &host {
            Some(why) if area.height >= 4 => {
                let line =
                    Line::from_spans([Span::role(format!(" Lua: {}", escape(why)), Role::Warning)]);
                surface.line(area.row(0), &line);
                Rect::new(area.x, area.y + 1, area.width, area.height - 1)
            }
            _ => area,
        };
        if rows.is_empty() {
            let text = match (&problem, read) {
                (Some(why), _) => format!(" Scripts could not be read: {}", escape(why)),
                (None, false) => " Reading the scripts...".to_owned(),
                (None, true) => " No scripts. Put a .lua file in ~/.config/teapot/scripts/ or \
                                 .teapot/scripts/, then press r to load it."
                    .to_owned(),
            };
            let role = if problem.is_some() {
                Role::Error
            } else {
                Role::Muted
            };
            let line = Line::from_spans([Span::role(text, role)]);
            surface.text(area, &[line], Wrap::Word);
            return;
        }
        let detail_rows = if area.height >= DETAIL_ROWS + 6 {
            DETAIL_ROWS
        } else {
            0
        };
        let table = Rect::new(
            area.x,
            area.y,
            area.width,
            area.height.saturating_sub(detail_rows),
        );
        draw_table(surface, table, &rows, selected);
        if detail_rows > 0 {
            let at = Rect::new(area.x, table.bottom(), area.width, detail_rows);
            if let Some(row) = rows.get(selected) {
                draw_detail(surface, at, row, project.as_ref());
            }
        }
    }
}

const NAME_W: usize = 18;
const SOURCE_W: usize = 8;
const STATE_W: usize = 11;
const COUNT_W: usize = 6;

/// The table's hooks cell (bn-49zf). A count is shown when hooks are
/// reported; `0` only for a running script that registers nothing at all (a
/// verified zero); `-` when the count says nothing: the script does not run,
/// or its work is checks and leads (the bundled checks), not hooks.
fn hooks_cell(row: &ScriptRow) -> String {
    if !row.hooks.is_empty() {
        return row.hooks.len().to_string();
    }
    let applies = row.state == state::RUNNING && row.checks.is_empty() && row.leads.is_empty();
    if applies { "0" } else { "-" }.to_owned()
}

fn draw_table(surface: &mut Surface<'_, '_>, area: Rect, rows: &[ScriptRow], selected: usize) {
    let width = usize::from(area.width);
    let fixed = 1 + 1 + SOURCE_W + 1 + STATE_W + 1 + COUNT_W + 1 + COUNT_W + 1;
    let name_w = rows
        .iter()
        .map(|row| Span::raw(row.name.as_str()).width())
        .max()
        .unwrap_or(NAME_W)
        .clamp(NAME_W, width.saturating_sub(fixed + 12).max(NAME_W));
    let error_w = width.saturating_sub(fixed + name_w).max(4);
    let head = format!(
        " {} {} {} {} {} {}",
        fit("name", name_w),
        fit("source", SOURCE_W),
        fit("state", STATE_W),
        fit("hooks", COUNT_W),
        fit("cmds", COUNT_W),
        fit("last error", error_w)
    );
    surface.line(
        area.row(0),
        &Line::from_spans([Span::role(head, Role::Header)]),
    );
    let visible = usize::from(area.height.saturating_sub(1));
    // Keep the selected row on screen.
    let first = selected.saturating_sub(visible.saturating_sub(1));
    for (i, row) in rows.iter().enumerate().skip(first).take(visible) {
        let y = u16::try_from(i - first + 1).unwrap_or(u16::MAX);
        let line_area = area.row(y);
        let marker = if i == selected {
            Style::new().reverse()
        } else {
            Style::new()
        };
        let error = short_error(row).unwrap_or_default();
        let spans = [
            Span::styled(
                format!(
                    " {} {} ",
                    fit(&row.name, name_w),
                    fit(&row.source, SOURCE_W)
                ),
                marker,
            ),
            Span::styled(
                fit(&row.state, STATE_W),
                if i == selected {
                    marker
                } else {
                    role_of(&row.state).style()
                },
            ),
            Span::styled(
                format!(
                    " {} {} ",
                    fit(&hooks_cell(row), COUNT_W),
                    fit(&row.commands.len().to_string(), COUNT_W)
                ),
                marker,
            ),
            Span::styled(
                fit(&error, error_w),
                if i == selected {
                    marker
                } else {
                    Role::Error.style()
                },
            ),
        ];
        surface.line(line_area, &Line::from_spans(spans));
        surface.record_hit(line_area, ROW, i);
    }
}

/// The row's error with the script's directory cut off its file name
/// (`/home/u/.config/teapot/scripts/a.lua:7: x` becomes `a.lua:7: x`), so
/// the line and the message fit; the full path is in the `file` line.
fn short_error(row: &ScriptRow) -> Option<String> {
    let error = row.error.as_deref()?;
    let short = row
        .file
        .as_deref()
        .and_then(|file| {
            let name = file.rsplit('/').next()?;
            error.strip_prefix(file).map(|rest| format!("{name}{rest}"))
        })
        .unwrap_or_else(|| error.to_owned());
    Some(short)
}

fn draw_detail(
    surface: &mut Surface<'_, '_>,
    area: Rect,
    row: &ScriptRow,
    project: Option<&PrintedFlag>,
) {
    let mut lines: Vec<Line<'_>> = Vec::new();
    let muted = |text: String| Line::from_spans([Span::role(text, Role::Muted)]);
    let plain = |label: &str, text: String| {
        Line::from_spans([
            Span::role(format!(" {label}: "), Role::Muted),
            Span::raw(text),
        ])
    };
    lines.push(Line::from_spans([
        Span::role(format!(" {}", escape(&row.name)), Role::Header),
        Span::role(
            format!("  {} / {}", escape(&row.source), escape(&row.state)),
            role_of(&row.state),
        ),
    ]));
    if let Some(error) = short_error(row) {
        lines.push(Line::from_spans([
            Span::role(" error: ", Role::Muted),
            Span::role(escape(&error), Role::Error),
        ]));
    }
    lines.push(plain(
        "file",
        row.file
            .as_deref()
            .map_or_else(|| "(bundled)".to_owned(), escape),
    ));
    if !row.hooks.is_empty() {
        let hooks: Vec<&str> = row.hooks.iter().map(|h| h.text.as_str()).collect();
        lines.push(plain("hooks", escape(&hooks.join(", "))));
    } else if row.state == state::RUNNING && hooks_cell(row) == "-" {
        // bn-49zf: the table's `-` says why. A script that does not run
        // needs no line: its state says it.
        lines.push(plain(
            "hooks",
            "none (it registers checks or leads, not hooks)".to_owned(),
        ));
    }
    if !row.commands.is_empty() {
        lines.push(plain("commands", escape(&row.commands.join(", "))));
    }
    if let Some(note) = &row.note {
        lines.push(muted(format!(" {}", escape(note))));
    }
    if let Some(by) = &row.overridden_by {
        lines.push(muted(format!(
            " overridden by the {} script of that name",
            escape(by)
        )));
    }
    if row.previous_running && row.note.is_none() {
        lines.push(muted(" the previous revision goes on running".to_owned()));
    }
    if let Some(failure) = &row.last_failure {
        lines.push(plain("last failure", escape(failure)));
    }
    if row.state == state::DISABLED {
        lines.push(Line::from_spans([
            Span::role(" fix: ", Role::Muted),
            Span::role(
                escape(row.fix.as_deref().unwrap_or("teapot scripts reload")),
                Role::Accent,
            ),
            Span::role("  (after fixing the script)", Role::Muted),
        ]));
    }
    if row.state == state::UNTRUSTED {
        lines.push(Line::from_spans([
            Span::role(" trust: ", Role::Muted),
            Span::role(escape(&trust_command(row, project)), Role::Accent),
            Span::role(
                "  (in a terminal; it asks you to type a confirmation)",
                Role::Muted,
            ),
        ]));
    }
    let at = Rect::new(area.x, area.y, area.width, area.height);
    surface.text(at, &lines, Wrap::Word);
}
