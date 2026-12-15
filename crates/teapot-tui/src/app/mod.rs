//! The application model: messages, `init`, `update`, `view`, `subscriptions`,
//! and the overlay stack.
//!
//! Foundation bones add one line each in their marked slot (bn-3tu Dirty,
//! bn-381 tick, bn-1vd keys, bn-2ws mouse, bn-2kd shell); views and overlays
//! plug in through `actions` and `crate::overlays`, not here.
//!
//! `update` gives every key, mouse and paste event to the overlay stack first
//! ([`ModalStack::handle`]); only when no overlay is open does the event reach
//! the slots below. Ticks, Dirty and resizes always reach the slots.
//!
//! Owner: bn-12r.

pub mod actions;
pub mod attach;
pub mod client;
pub mod keymap;
pub mod quit;
pub mod tick;

use crate::render_backend::{
    Cmd, Confirm, Event, LogBuffer, Modal, ModalStack, Model, MouseButton, MouseKind, Rect, Routed,
    Surface,
};

/// The app's messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    /// A terminal or engine event.
    Event(Event),
    /// Leave the TUI now (`quit` asks first when this TUI owns its engine).
    Quit,
    // bn-1cq: what the engine has active, for the quit question.
    /// What is active in the engine this TUI owns arrived.
    QuitActive(Box<quit::Active>),
    /// The person answered the quit question.
    QuitChoice(quit::Choice),
    // bn-1vd: a UI action from a key, the palette or the command line.
    /// Run the action with this id (`actions::ACTIONS`).
    Action(actions::ActionId),
    /// The person said yes to the question a destructive command asked.
    ActionConfirmed(actions::ActionId),
    /// The person said yes to the confirm of [`App::confirm_then`] with this
    /// number.
    Confirmed(u64),
    /// The person said no to it.
    Declined(u64),
    /// A registry command an action sent has finished.
    CommandDone(Box<actions::CommandDone>),
    // bn-2c0y: what the `:` line, the palette and the result overlay hand over.
    /// A call, a filter or a line to open (`overlays::command_line`).
    Line(crate::overlays::command_line::Request),
}

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        Self::Event(e)
    }
}

type ConfirmRun = Box<dyn FnOnce(&mut App) -> Cmd<Msg> + Send>;

/// The actions of the confirms that are open, by number.
#[derive(Default)]
struct ConfirmRuns {
    last: u64,
    runs: std::collections::BTreeMap<u64, ConfirmRun>,
}

impl std::fmt::Debug for ConfirmRuns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmRuns")
            .field("last", &self.last)
            .field("open", &self.runs.len())
            .finish()
    }
}

/// The TUI's model.
#[derive(Debug)]
pub struct App {
    /// Overlays, confirm dialogs on top (see `crate::overlays`).
    overlays: ModalStack<Msg>,
    // Opt-in PTY measurement counter; never enabled in normal output.
    paint_keys: Option<u64>,
    /// The in-app log (bn-pcp's log view reads it).
    log: LogBuffer,
    // bn-3tu: the view store and bridge handle.
    /// The engine bridge and its view store (`crate::bridge`).
    pub(crate) bridge: crate::bridge::Bridge,
    // (end of bn-3tu's fields)
    // bn-1nb: this TUI's selection, published for `@sel` (`attach`), and
    // the flow stream's filter with the filter generation it follows.
    selection: Option<attach::Selection>,
    tail_filter: Option<(attach::TailFilter, u64)>,

    // bn-3gx: the Flows view (flow table; bn-2un's message pane).
    pub(crate) flows: crate::views::flows::FlowsView,

    // bn-381: tick state (last input, current period).
    tick: tick::Tick,

    // bn-1vd: the keymap (defaults plus the user's) with the key dispatcher,
    // the command client, and the last command's reply.
    pub(crate) keymap: keymap::Keymap,
    pub(crate) client: Option<client::SharedClient>,
    last_command: Option<actions::CommandDone>,
    // bn-2ws: mouse state (drag in progress).

    // bn-2kd: shell state (focused view, toasts, header data) and the time
    // of the last tick.
    shell: crate::shell::Shell,
    last_tick: Option<std::time::Instant>,

    // bn-13v: the filter bar (the filter in force, its counts, completion).
    pub(crate) filter: crate::overlays::filter_bar::FilterBar,

    // bn-2to: the scope as last listed and the change a dialog confirmed.
    pub(crate) scope: crate::overlays::scope::ScopeHandle,

    // bn-1cq: quit state (does this TUI own its engine, is a check running).
    quit: quit::State,

    // bn-2c0y: the `:` line's history.
    pub(crate) command_history: crate::overlays::command_line::History,

    // bn-317: the intercept switch, queue and rules as last read, and the
    // open intercept editor.
    pub(crate) intercept: crate::overlays::intercept::InterceptHandle,
    // M3 (notes/m3-layout.md): one field per bone, under its own slot.
    // bn-1904: the Scripts view and the script commands the palette lists.
    pub(crate) scripts: crate::views::scripts::ScriptsHandle,

    // bn-2dne: noise shown or hidden (kept per project) and how many are hidden.
    pub(crate) noise: crate::views::flows::noise::NoiseHandle,
    // bn-11e7: the scope offer and the hosts dismissed.
    pub(crate) offer: crate::shell::scope_offer::OfferHandle,
    // M4 (notes/m4-layout.md): one field per bone, under its own slot.
    // bn-1ygk: the Sitemap view.
    pub(crate) sitemap: crate::views::sitemap::SitemapView,
    // bn-1upj: the Sessions view.
    pub(crate) sessions: crate::views::sessions::SessionsView,

    // bn-31vi: the default session and the running jobs count for the header.
    pub(crate) session_state: crate::shell::session_state::SessionsHandle,
    // M5 (notes/m5-layout.md): one field per bone, under its own slot.
    // bn-3u30: the Findings view.
    pub(crate) findings: crate::views::findings::FindingsView,
    // bn-26xc: the Leads view (and the flows with a lead, for the marker).
    pub(crate) leads: crate::views::leads::LeadsView,
    // bn-20dy: the Jobs view.
    pub(crate) jobs: crate::views::jobs::JobsView,
    // bn-294t: the findings count for the header and the scan dialog.
    pub(crate) findings_count: crate::shell::findings_count::CountHandle,
    pub(crate) scan_dialog: crate::overlays::scan_dialog::ScanHandle,
    /// What each open confirm runs on yes, by its number (bn-e3up).
    confirms: ConfirmRuns,
    // M6 (notes/m6-layout.md): application state.
    // bn-2tug: Tour overlay and progress.
    pub(crate) tour: crate::overlays::tour::progress::TourHandle,
    // bn-q1xx: WebSocket message pane and editor.
    pub(crate) websocket_editor: crate::overlays::websocket_intercept::Handle,
    // bn-f6h6: the commands that wait, each on its own thread.
    pub(crate) waits: crate::overlays::result::waiting::Waits,
    // bn-zt85: the CLI's text output for the `:` line's results.
    result_text: Option<crate::overlays::result::TextRenderer>,
    // bn-oy72: the session offer (an in-scope login or token no session holds).
    pub(crate) session_offer: crate::shell::session_offer::SessionOfferHandle,
}

impl App {
    /// A model whose log view shows `log` (the buffer `log_sink::install`
    /// feeds).
    #[must_use]
    pub fn new(log: LogBuffer) -> Self {
        Self {
            bridge: crate::bridge::Bridge::detached(),
            // bn-1nb: no selection published until attached.
            selection: None,
            tail_filter: None,
            overlays: ModalStack::new(),
            paint_keys: (std::env::var_os("TEAPOT_DEBUG_PAINT").as_deref()
                == Some(std::ffi::OsStr::new("1")))
            .then_some(0),
            log,
            // bn-3tu: the view store and bridge handle.
            // bn-3gx: the Flows view.
            flows: crate::views::flows::FlowsView::new(),

            // bn-381: tick state.
            tick: tick::Tick::new(),

            // bn-1vd: the default keys; the flow table has the focus.
            keymap: Self::home_keymap(keymap::Keymap::defaults(actions::ACTIONS)),
            client: None,
            last_command: None,
            // bn-2ws: mouse state.

            // bn-2kd: shell state.
            shell: crate::shell::Shell::default(),
            last_tick: None,

            // bn-13v: the filter bar.
            filter: crate::overlays::filter_bar::FilterBar::default(),

            // bn-2to: the scope dialogs' shared state.
            scope: crate::overlays::scope::ScopeHandle::default(),

            // bn-1cq: an attached TUI until told it owns the engine.
            quit: quit::State::default(),

            // bn-2c0y: the `:` line's history.
            command_history: crate::overlays::command_line::History::default(),

            // bn-317: nothing read yet; the first tick reads the queue.
            intercept: crate::overlays::intercept::InterceptHandle::default(),
            // M3 (notes/m3-layout.md), as in the struct.
            // bn-1904.
            scripts: crate::views::scripts::ScriptsHandle::default(),

            // bn-2dne.
            noise: crate::views::flows::noise::NoiseHandle::default(),
            // bn-11e7.
            offer: crate::shell::scope_offer::OfferHandle::default(),
            // M4 (notes/m4-layout.md), as in the struct.
            // bn-1ygk.
            sitemap: crate::views::sitemap::SitemapView::default(),
            // bn-1upj.
            sessions: crate::views::sessions::SessionsView::default(),

            // bn-31vi.
            session_state: crate::shell::session_state::SessionsHandle::default(),
            // M5 (notes/m5-layout.md), as in the struct.
            // bn-3u30.
            findings: crate::views::findings::FindingsView::default(),
            // bn-26xc.
            leads: crate::views::leads::LeadsView::default(),
            // bn-20dy.
            jobs: crate::views::jobs::JobsView::default(),
            // bn-294t.
            findings_count: crate::shell::findings_count::CountHandle::default(),
            scan_dialog: crate::overlays::scan_dialog::ScanHandle::default(),
            confirms: ConfirmRuns::default(),
            // M6 (notes/m6-layout.md): initial application state.
            // bn-2tug: Tour overlay and progress.
            tour: crate::overlays::tour::progress::TourHandle::default(),
            // bn-q1xx: WebSocket message pane and editor.
            websocket_editor: crate::overlays::websocket_intercept::Handle::default(),
            waits: crate::overlays::result::waiting::Waits::default(),
            result_text: None,
            // bn-oy72.
            session_offer: crate::shell::session_offer::SessionOfferHandle::default(),
        }
    }

    /// bn-zt85: shows the `:` line's results as `renderer` writes them (the
    /// CLI's text output), with the JSON a key away.
    #[must_use]
    pub fn with_result_text(mut self, renderer: crate::overlays::result::TextRenderer) -> Self {
        self.result_text = Some(renderer);
        self
    }

    /// The renderer of the `:` line's results, if the app has one.
    #[must_use]
    pub const fn result_text(&self) -> Option<&crate::overlays::result::TextRenderer> {
        self.result_text.as_ref()
    }

    // bn-1vd: keymap and commands.

    fn home_keymap(mut keymap: keymap::Keymap) -> keymap::Keymap {
        keymap.keys_mut().set_active(&[actions::FLOWS]);
        keymap
    }

    /// Uses `keymap` (the defaults with the user's file on top, see
    /// [`keymap::Keymap::load_user`]) from now on.
    #[must_use]
    pub fn with_keymap(mut self, keymap: keymap::Keymap) -> Self {
        self.keymap = Self::home_keymap(keymap);
        self
    }

    /// Sends the commands of keys and actions through `client`.
    #[must_use]
    pub fn with_client(mut self, client: client::SharedClient) -> Self {
        self.client = Some(client);
        self
    }

    /// Gives the header and help the active project from the first frame.
    #[must_use]
    pub fn with_project_path(mut self, path: String) -> Self {
        self.shell.header_mut().set_project_path(path);
        self
    }

    /// bn-1n7m: the engine is on `dest`, over SSH (`teapot --remote`): the
    /// header shows it before the project.
    #[must_use]
    pub fn with_remote(mut self, dest: String) -> Self {
        self.shell.header_mut().set_remote(dest);
        self
    }

    /// The text the commands the TUI prints for a person (the trust command)
    /// carry for the project, ` --project <dir>`; `None` for no flag. The
    /// caller takes the decision from the CLI's one rule
    /// (`teapot::printed::project_flag`, bn-20av).
    #[must_use]
    pub fn with_printed_project(self, project: Option<String>) -> Self {
        self.scripts.set_project(project);
        self
    }

    /// bn-1n7m: the engine is on `dest` (`teapot --remote`): the commands
    /// the TUI prints for a person carry `--remote DEST [--project DIR]`,
    /// built from known words (`teapot_api::shell`).
    #[must_use]
    pub fn with_printed_remote(self, dest: String, dir: Option<String>) -> Self {
        self.scripts.set_remote(dest, dir);
        self
    }

    /// The keymap: bindings for help and the footer, `resolve` for overlays.
    #[must_use]
    pub const fn keymap(&self) -> &keymap::Keymap {
        &self.keymap
    }

    /// Why the user's keymap file was not used, if it was not (the shell
    /// shows it once).
    #[must_use]
    pub fn keymap_problem(&self) -> Option<String> {
        self.keymap.problem().map(|(path, error)| {
            path.map_or_else(
                || error.to_string(),
                |path| format!("{}: {error}", path.display()),
            )
        })
    }

    /// Focuses `view` and its keys (bn-1904).
    pub fn focus_view(&mut self, view: crate::views::View) {
        let context = self.shell.focus(view).to_owned();
        self.set_context(&context);
    }

    /// Names the view that has the focus; its keys are active with the
    /// global ones.
    pub fn set_context(&mut self, context: &str) {
        self.keymap.keys_mut().set_active(&[context]);
        // bn-2kd: the footer shows the keys of this context.
        self.shell.set_context(context);
    }

    // bn-2kd: the shell.

    /// The frame's state: focused view, header data, toasts.
    #[must_use]
    pub const fn shell(&self) -> &crate::shell::Shell {
        &self.shell
    }

    /// Shows a toast (the text is escaped).
    pub fn toast(&mut self, level: crate::shell::toasts::Level, text: &str) {
        self.shell.toast(level, text);
    }

    pub(crate) fn pause_notices(&mut self, clear: bool, messages: &[String]) {
        self.shell.pause_notices(clear, messages);
    }

    /// Shows a toast about a file: the text, then the path last (the path is
    /// the part shortened when the toast does not fit).
    pub fn toast_with_path(
        &mut self,
        level: crate::shell::toasts::Level,
        text: &str,
        path: Option<&str>,
    ) {
        self.shell.toast_with_path(level, text, path);
    }

    /// Puts `text` on the status line (the text is escaped).
    pub fn set_status(&mut self, role: crate::render_backend::Role, text: &str) {
        self.shell.set_status(role, text);
    }

    /// Puts a command's result or refusal on the status line, in place of
    /// what is there (bn-1upj: the Sessions view's actions).
    pub fn show_result(&mut self, role: crate::render_backend::Role, text: &str) {
        self.shell.show_result(role, text);
    }

    /// Sets the intercept state the header shows (bn-317).
    pub const fn set_intercept(&mut self, intercept: Option<crate::shell::header::Intercept>) {
        self.shell.header_mut().set_intercept(intercept);
    }

    /// The sessions the header last read (bn-31vi); a test sets its period.
    #[must_use]
    pub const fn sessions_read(&self) -> &crate::shell::session_state::SessionsHandle {
        &self.session_state
    }

    /// Sets the findings count the header shows (bn-294t); `None` hides it.
    pub const fn set_findings(&mut self, findings: Option<u64>) {
        self.shell.header_mut().set_findings(findings);
    }

    /// The findings count's read (bn-294t); a test sets its period.
    #[must_use]
    pub const fn findings_read(&self) -> &crate::shell::findings_count::CountHandle {
        &self.findings_count
    }

    /// The scan dialog's state (bn-294t); a test reads what it would start.
    #[must_use]
    pub const fn scan_dialog(&self) -> &crate::overlays::scan_dialog::ScanHandle {
        &self.scan_dialog
    }

    /// Sets what the header says of the default session (bn-31vi).
    pub fn set_default_session(&mut self, state: crate::shell::header::SessionState) {
        self.shell.header_mut().set_session(state);
    }

    /// Ages toasts and the status timer by `dt` without asking the engine
    /// (a test moves time with it; the tick uses [`App::tick_shell`]).
    pub fn age_shell(&mut self, dt: std::time::Duration) {
        self.shell.age(dt);
    }

    /// Ages toasts by `dt` and, when the engine's status is due, asks for it.
    /// The model's tick calls this with the time since the last tick; a test
    /// calls it to move time.
    pub fn tick_shell(&mut self, dt: std::time::Duration) -> Cmd<Msg> {
        // A client is the only way to ask; with none the header stays at `?`.
        if self.shell.tick(dt) {
            if self.client.is_some() {
                return actions::run_call(
                    self,
                    crate::shell::STATUS_ACTION,
                    crate::shell::status_call(),
                );
            }
            self.shell.on_done(&actions::CommandDone {
                action: crate::shell::STATUS_ACTION,
                call: crate::shell::status_call(),
                frozen: None,
                result: Err(teapot_api::registry::CommandError::system(
                    "no-engine",
                    "no engine is connected",
                )),
            });
        }
        Cmd::None
    }

    /// The reply of the last command an action sent, once.
    pub const fn take_command(&mut self) -> Option<actions::CommandDone> {
        self.last_command.take()
    }

    /// The scope offer and the suggestions behind it (bn-11e7).
    #[must_use]
    pub const fn scope_offer(&self) -> &crate::shell::scope_offer::OfferHandle {
        &self.offer
    }

    /// Opens an overlay on top of the stack.
    pub fn open(&mut self, overlay: impl Modal<Msg> + 'static) {
        self.overlays.push(overlay);
    }

    /// Closes the top overlay when it is the one named `name` (an overlay
    /// whose work a worker finished, bn-317). True when it was closed.
    pub fn close_overlay(&mut self, name: &str) -> bool {
        if self.overlays.top() == Some(name) {
            self.overlays.pop();
            return true;
        }
        false
    }

    /// Asks a yes/no question and runs `run` on yes (bn-e3up). The question
    /// and `run` are one unit: they are built together from the call they
    /// are about, and each confirm has its own number, so an answer to one
    /// never runs another's. No (Escape too) drops `run`.
    pub fn confirm_then(
        &mut self,
        title: &str,
        question: String,
        labels: (&str, &str),
        run: impl FnOnce(&mut Self) -> Cmd<Msg> + Send + 'static,
    ) {
        self.confirms.last += 1;
        let op = self.confirms.last;
        self.confirms.runs.insert(op, Box::new(run));
        self.open(
            Confirm::new(title, question, Msg::Confirmed(op))
                .on_no(Msg::Declined(op))
                .labels(labels.0, labels.1),
        );
    }

    /// Asks a yes/no question; `confirm`'s message is delivered to `update`
    /// on yes.
    pub fn confirm(&mut self, confirm: Confirm<Msg>) {
        self.open(confirm);
    }

    /// The open overlays.
    #[must_use]
    pub const fn overlays(&self) -> &ModalStack<Msg> {
        &self.overlays
    }

    /// The action the footer names for a key an overlay handles itself: no
    /// keymap action runs it (bn-dok4).
    pub const OVERLAY_KEY: actions::ActionId = "overlay.key";

    /// The keys the footer shows now (bn-2kd): the focused view's and the
    /// global ones. While an overlay is open it swallows every key but the
    /// stop key, so the footer shows the stop key and the keys of the top
    /// overlay ([`Modal::footer`]), nothing of the view below (bn-uhe4,
    /// bn-dok4). Closing the overlay brings the view's back.
    #[must_use]
    pub fn footer_keys(&self) -> Vec<crate::app::keymap::FooterKey> {
        let Some(overlay) = self.overlays.footer() else {
            let mut keys = self.keymap.footer(&[self.shell.context()]);
            // bn-3s58: the Sessions view shows the keys of the panel it is on.
            if self.shell.view() == crate::views::View::Sessions {
                crate::views::sessions::footer_for_panel(self.sessions.panel(), &mut keys);
            }
            crate::shell::scope_offer::footer(self, &mut keys);
            return keys;
        };
        let mut keys: Vec<_> = self
            .keymap
            .footer(&[])
            .into_iter()
            .filter(|k| k.action == actions::STOP)
            .collect();
        keys.extend(
            overlay
                .into_iter()
                .map(|(chord, hint)| crate::app::keymap::FooterKey {
                    chord,
                    hint,
                    action: Self::OVERLAY_KEY,
                }),
        );
        keys
    }

    /// The in-app log.
    #[must_use]
    pub const fn log(&self) -> &LogBuffer {
        &self.log
    }

    const fn count_paint_key(&mut self, event: &Event) {
        if matches!(event, Event::Key(_))
            && let Some(keys) = &mut self.paint_keys
        {
            *keys = keys.saturating_add(1);
        }
    }

    #[allow(
        clippy::match_same_arms,
        reason = "one arm per bone's slot; each bone fills its own"
    )]
    #[allow(
        clippy::too_many_lines,
        reason = "the event dispatch keeps the views' integration slots together"
    )]
    fn on_event(&mut self, event: Event) -> Cmd<Msg> {
        self.count_paint_key(&event);
        // bn-1vd: the stop key works in every state, over any overlay.
        if let Some(cmd) = actions::stop_key(self, &event) {
            return cmd;
        }
        match self.overlays.handle(&event) {
            Routed::ToApp => {}
            Routed::Taken(None) => return Cmd::None,
            Routed::Taken(Some(msg)) => return self.update(msg),
        }
        match event {
            Event::Key(key) => {
                // bn-1vd: keys — a bound key runs its action; Ctrl-C is
                // bound to quit in the table.
                if let Some(cmd) = actions::on_key(self, key) {
                    return cmd;
                }
                // bn-2kd: a key nothing is bound to reaches here, for the
                // view with the focus.
            }

            Event::Mouse(mouse) => {
                // bn-2ws: mouse — route by `mouse.hit`.

                // bn-2kd: a click on a tab focuses its view.
                if mouse.kind == MouseKind::Down(MouseButton::Left)
                    && let Some(hit) = mouse.hit
                    && hit.target == crate::shell::TAB
                    && self.shell.on_tab(hit.index)
                {
                    let context = self.shell.context().to_owned();
                    self.set_context(&context);
                }

                // bn-31vi: a click on `jobs: N` in the header opens the jobs.
                if mouse.kind == MouseKind::Down(MouseButton::Left)
                    && let Some(hit) = mouse.hit
                    && hit.target == crate::shell::header::JOBS
                {
                    // bn-20dy: it shows the Jobs view now, not the overlay.
                    return crate::views::jobs::show(self);
                }

                // M6 (notes/m6-layout.md): mouse handling.
                // bn-2tug: Tour overlay and progress.
                // bn-q1xx: WebSocket message pane and editor.
                // bn-3gx: the Flows view (divider drag, header, rows, wheel);
                // bn-2un: the message pane fetches a flow a click selected.
                if self.shell.view() == crate::views::View::Scripts {
                    return crate::views::scripts::on_mouse(self, &mouse);
                }
                // bn-1ygk: the Sitemap view's tree and flows pane.
                if self.shell.view() == crate::views::View::Sitemap {
                    return crate::views::sitemap::on_mouse(self, &mouse);
                }
                // bn-1upj: the Sessions view's panels, lists and grid.
                if self.shell.view() == crate::views::View::Sessions {
                    return crate::views::sessions::on_mouse(self, &mouse);
                }
                // M5 (notes/m5-layout.md): one block per bone, under its own slot.
                // bn-3u30: the Findings view.
                if self.shell.view() == crate::views::View::Findings {
                    return crate::views::findings::on_mouse(self, &mouse);
                }

                // bn-26xc: the Leads view.
                if self.shell.view() == crate::views::View::Leads {
                    return crate::views::leads::on_mouse(self, &mouse);
                }

                // bn-20dy: the Jobs view.
                if self.shell.view() == crate::views::View::Jobs {
                    return crate::views::jobs::on_mouse(self, &mouse);
                }

                return crate::views::flows::on_mouse(self, &mouse);
            }

            Event::Tick => {
                // bn-381: tick — the keymap's chord timeout and the period
                // switch run in `tick::around`, which wraps every event.

                // bn-2kd: age toasts, poll the engine's status.
                // bn-1cq: a lost terminal or a termination signal quits.
                if let Some(cmd) = quit::on_tick(self) {
                    return cmd;
                }
                let now = std::time::Instant::now();
                let dt = self.last_tick.map_or(std::time::Duration::ZERO, |last| {
                    now.saturating_duration_since(last)
                        .min(std::time::Duration::from_secs(1))
                });
                self.last_tick = Some(now);
                let shell = self.tick_shell(dt);
                // bn-317: read the intercept queue on attach and now and then.
                let intercept = crate::overlays::intercept::on_tick(self, dt);
                // bn-2dne: the hidden-noise count follows flows that stream in.
                let noise = crate::views::flows::noise::on_tick(self, dt);
                // bn-11e7: read the scope suggestions on attach and now and then.
                let offer = crate::shell::scope_offer::on_tick(self, dt);
                // bn-1904: read the scripts and their commands now and then.
                let scripts = crate::views::scripts::on_tick(self, dt);
                // M4 (notes/m4-layout.md): each bone adds its tick under its
                // slot and its `Cmd` to the batch below.
                // bn-1ygk: the Sitemap view (refreshed on Dirty, if not here).
                let sitemap = crate::views::sitemap::on_tick(self, dt);

                // bn-1upj: the Sessions view.
                let sessions = crate::views::sessions::on_tick(self, dt);

                // bn-31vi: the default session, now and then (at most every 2 s
                // of tick time); the running jobs ride on the status poll.
                let session = crate::shell::session_state::on_tick(self, dt);
                // M5 (notes/m5-layout.md): each bone pushes its tick's `Cmd`
                // onto `batch` under its own slot, so no bone edits the line
                // that makes it.
                #[allow(unused_mut, reason = "the M5 view bones push their ticks onto it")]
                let mut batch = vec![
                    shell, intercept, noise, offer, scripts, sitemap, sessions, session,
                ];
                // bn-3u30: the Findings view.
                batch.push(crate::views::findings::on_tick(self, dt));

                // bn-26xc: the Leads view (and the lead marker's read).
                batch.push(crate::views::leads::on_tick(self, dt));

                // bn-20dy: the Jobs view (a `flows race` reply of this session
                // is kept for its grouped table; the read waits for the view).
                self.jobs.note_command(self.last_command.as_ref());
                batch.push(crate::views::jobs::on_tick(self, dt));

                // bn-294t: the findings count (read again when the engine
                // said something changed: see `Event::Dirty`).
                batch.push(crate::shell::findings_count::on_tick(self, dt));

                // M6 (notes/m6-layout.md): tick handling.
                // bn-2tug: Tour overlay and progress.
                batch.push(crate::overlays::tour::progress::on_tick(self, dt));
                // bn-q1xx: WebSocket message pane and editor.
                batch.push(crate::views::flows::websocket::on_tick(self, dt));
                // bn-f6h6: the answers of commands that waited.
                batch.push(crate::overlays::result::waiting::on_tick(self));
                // bn-oy72: read the session offers on attach and now and then.
                batch.push(crate::shell::session_offer::on_tick(self, dt));

                return Cmd::Batch(batch);
            }

            Event::Dirty => {
                // bn-3tu: Dirty — acknowledge, then read the view store.
                self.bridge.on_dirty();
                // bn-3gx: the flow table takes in the new rows; bn-2un: the
                // message pane fetches a flow the follow selected.
                let flows = crate::views::flows::on_dirty(self);
                // bn-2w4y: the hidden-noise count is read again on the next tick.
                crate::views::flows::noise::on_flows_changed(self);

                // bn-13v: the filter bar learns hosts and the shown count.
                crate::overlays::filter_bar::on_dirty(self);

                // bn-317: a flow paused or let go: read the queue again.
                let intercept = crate::overlays::intercept::on_dirty(self);
                // bn-1ygk: the site map is stale; a flow Enter asked for is selected.
                let sitemap = crate::views::sitemap::on_dirty(self);
                // bn-1upj: an evidence flow Enter asked Flows for is selected.
                let sessions = crate::views::sessions::on_dirty(self);
                // M5 (notes/m5-layout.md): each bone pushes its `Cmd` onto
                // `batch` under its own slot.
                #[allow(unused_mut, reason = "the M5 view bones push onto it")]
                let mut batch = vec![flows, intercept, sitemap, sessions];
                // bn-3u30: the Findings view (a flow Enter asked for).
                batch.push(crate::views::findings::on_dirty(self));

                // bn-26xc: the Leads view and the lead marker.
                batch.push(crate::views::leads::on_dirty(self));

                // bn-20dy: the Jobs view (a flow Enter or `o` asked for).
                batch.push(crate::views::jobs::on_dirty(self));

                // bn-294t: a finding may have arrived: read the header's count
                // on the next tick.
                // M6 (notes/m6-layout.md): dirty handling.
                // bn-2tug: Tour overlay and progress.
                // bn-q1xx: WebSocket message pane and editor.
                self.findings_count.stale();

                return Cmd::Batch(batch);
            }

            Event::Resize { .. } | Event::Paste(_) | Event::Focus(_) => {}
        }
        Cmd::None
    }
}

impl Model for App {
    type Msg = Msg;

    fn init(&mut self) -> Cmd<Msg> {
        // bn-381: the first tick period.
        // bn-2kd: a keymap file that was not used is said once.
        if let Some(problem) = self.keymap_problem() {
            self.shell.toast(
                crate::shell::toasts::Level::Error,
                &format!("keymap: {problem}"),
            );
        }
        Cmd::Tick(tick::IDLE)
    }

    fn update(&mut self, msg: Msg) -> Cmd<Msg> {
        let cmd = match msg {
            // bn-381: tick bookkeeping around every event.
            Msg::Event(event) => tick::around(self, event, Self::on_event),
            // bn-f6h6: no wait outlives the TUI.
            Msg::Quit => {
                self.waits.end_all();
                Cmd::Quit
            }
            // bn-1cq: the quit question and its answer.
            Msg::QuitActive(active) => quit::on_active(self, &active),
            Msg::QuitChoice(choice) => quit::on_choice(self, choice),
            // bn-1vd: actions and their replies.
            msg @ (Msg::Action(_) | Msg::ActionConfirmed(_) | Msg::CommandDone(_)) => {
                if let Msg::CommandDone(done) = &msg {
                    if crate::views::flows::websocket::on_done(self, done) {
                        return Cmd::None;
                    }
                    if crate::overlays::websocket_intercept::on_done(self, done) {
                        return if done.result.is_ok()
                            && done.action == crate::overlays::websocket_intercept::DECIDE
                        {
                            crate::overlays::intercept::poll(self)
                        } else {
                            Cmd::None
                        };
                    }
                }
                // bn-2kd: refusals and the stop report become toasts; the
                // shell's own status poll goes no further.
                if let Msg::CommandDone(done) = &msg
                    && self.shell.on_done(done)
                {
                    return Cmd::None;
                }
                // bn-1904: a reload that worked: read the scripts at once.
                let reloaded = if let Msg::CommandDone(done) = &msg {
                    crate::views::scripts::on_done(self, done)
                } else {
                    None
                };
                let cmd = actions::update(self, msg);
                match reloaded {
                    Some(read) => Cmd::Batch(vec![cmd, read]),
                    None => cmd,
                }
            }
            // bn-e3up: the answer to a confirm that carries its own action.
            Msg::Confirmed(op) => {
                let run = self.confirms.runs.remove(&op);
                run.map_or(Cmd::None, |run| run(self))
            }
            Msg::Declined(op) => {
                self.confirms.runs.remove(&op);
                Cmd::None
            }
            // bn-2c0y: the `:` line's requests.
            Msg::Line(request) => crate::overlays::command_line::on_request(self, request),
        };
        // bn-1nb: a newly applied filter restarts `flows tail`.
        self.follow_filter();
        // bn-2dne: a newly applied filter needs its own hidden count.
        let noise = crate::views::flows::noise::after_update(self);
        Cmd::Batch(vec![cmd, noise])
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        // bn-2kd: shell — header, tabs, view, footer, toasts.
        // bn-1i1: the pass line has a row once a pass is attached.
        let mut areas = crate::shell::Areas::of(surface.area(), self.shell.pass().has_row());
        // bn-11e7: the scope offer has its own row, the last of the body, so
        // the status line and the noise count stay readable.
        // bn-oy72: the session offer shares the row; the scope offer wins.
        let session_offer =
            self.offer.current().is_none() && self.session_offer.current().is_some();
        let offer_row = ((self.offer.current().is_some() || session_offer)
            && areas.body.height > 3)
            .then(|| {
                areas.body.height -= 1;
                Rect::new(areas.body.x, areas.body.bottom(), areas.body.width, 1)
            });
        // bn-3ax5: the docked tour takes the bottom rows of the view; it
        // takes no keys.
        let tour_dock = crate::overlays::tour::dock_area(&self.tour, &mut areas.body);
        let keys = self.footer_keys();
        self.shell.draw_frame(surface, &areas, &keys);
        if self.shell.status().is_none()
            && let Some(loaded) = self.bridge.loading()
        {
            surface.line(
                areas.status,
                &crate::render_backend::Line::from_spans(vec![crate::render_backend::Span::raw(
                    format!(" loading flows: {loaded} rows"),
                )]),
            );
        }
        // bn-2dne: "N hidden (noise)" and its key, right of the status line.
        crate::views::flows::noise::draw(self, surface, areas.status);
        if let Some(row) = offer_row {
            if session_offer {
                crate::shell::session_offer::draw(&self.session_offer, surface, row);
            } else {
                crate::shell::scope_offer::draw(&self.offer, surface, row);
            }
        }

        // bn-13v: the filter line (the open bar draws itself as an overlay).
        if self.shell.view() == crate::views::View::Flows {
            self.filter.draw(surface, areas.filter);
        }

        // M6 (notes/m6-layout.md): drawing in and over the existing views.
        // bn-2tug: Tour overlay and progress.
        // bn-q1xx: WebSocket message pane and editor.
        // bn-3gx: the flow table and message pane draw in `areas.body`.
        match self.shell.view() {
            crate::views::View::Flows => self.draw_flows(surface, areas.body),
            // bn-1904: the Scripts view.
            crate::views::View::Scripts => self.draw_scripts(surface, areas.body),
            // M4 (notes/m4-layout.md): one arm per bone, under its own slot.
            // bn-1ygk: the Sitemap view.
            crate::views::View::Sitemap => self.draw_sitemap(surface, areas.body),
            // bn-1upj: the Sessions view.
            crate::views::View::Sessions => self.draw_sessions(surface, areas.body),
            // M5 (notes/m5-layout.md): one arm per bone, under its own slot.
            // bn-3u30: the Findings view.
            crate::views::View::Findings => self.draw_findings(surface, areas.body),
            // bn-26xc: the Leads view.
            crate::views::View::Leads => self.draw_leads(surface, areas.body),
            // bn-20dy: the Jobs view.
            crate::views::View::Jobs => self.draw_jobs(surface, areas.body),
        }
        if let Some((area, dock)) = tour_dock {
            crate::overlays::tour::draw_dock(&self.tour, surface, area, dock);
        }
        self.shell.draw_toasts(surface, areas.body);

        self.overlays.view(surface);

        // Fixed width and location allow a PTY reader to distinguish this
        // counter from user-controlled status text, even across overlays.
        if let Some(keys) = self.paint_keys
            && areas.status.width >= 22
            && areas.status.height > 0
        {
            let (rows, epoch, next) = self
                .bridge
                .with_store(|store| (store.rows().len(), store.epoch(), store.end_seq()));
            let gaps = self.bridge.stats().source_gaps;
            let loading = u8::from(self.bridge.loading().is_some());
            let marker = format!("K:{keys:020} R:{rows} E:{epoch} S:{next} G:{gaps} L:{loading} ");
            surface.line(
                Rect::new(areas.status.x, areas.status.y, areas.status.width, 1),
                &crate::render_backend::Line::from_spans([crate::render_backend::Span::raw(
                    marker,
                )]),
            );
        }
    }

    // bn-3tu: the engine bridge's Dirty thread (same id every call).
    fn subscriptions(
        &self,
    ) -> Vec<Box<dyn crate::render_backend::subscription::Subscription<Msg>>> {
        vec![self.bridge.subscription()]
    }
}

#[cfg(test)]
mod paint_tests {
    use super::*;
    use crate::render_backend::{Key, Simulator};

    #[test]
    fn marker_counts_keys_through_overlays_and_survives_resizes() {
        let mut app = App::new(LogBuffer::default());
        app.paint_keys = Some(0);
        let mut sim = Simulator::new(app);
        assert!(
            sim.screen(80, 24)
                .contains("K:00000000000000000000 R:0 E:0 S:0")
        );
        sim.model_mut()
            .confirm(Confirm::new("Quit", "Leave?", Msg::Quit));
        sim.keys(&[Key::char('x'), Key::char('x'), Key::char('n')]);
        let screen = sim.screen(40, 12);
        assert!(screen.contains("K:00000000000000000003"), "{screen}");
        sim.event(&Event::Resize {
            width: 100,
            height: 30,
        });
        assert!(sim.screen(100, 30).contains("K:00000000000000000003"));
        assert!(!sim.screen(21, 12).contains("K:"));
    }

    #[test]
    fn disabled_marker_does_not_appear() {
        let mut app = App::new(LogBuffer::default());
        app.paint_keys = None;
        let mut sim = Simulator::new(app);
        sim.key(Key::char('j'));
        assert!(!sim.screen(80, 24).contains("K:000000000000000000"));
    }
}
