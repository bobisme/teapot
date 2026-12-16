//! The filter line: narrows the flow table as you type; errors at the token with
//! the nearest field; shown/hidden counts.
//!
//! `f` (`filter.open`) opens the bar on the filter in force; `/`
//! (`search.open`) opens it empty for a new search (the old text is one Up
//! away in the history). While it is open:
//!
//! | Key | Does |
//! |---|---|
//! | typing, paste | edits; each change that parses is applied at once |
//! | Tab / Back-Tab | completes the selected candidate (opens the list when it is hidden) / selects the previous one |
//! | Up / Down | moves in the completion list, or recalls older / newer filters |
//! | Enter | keeps the filter and closes the bar (not while the text has an error) |
//! | Escape | hides the list; a second Escape puts back the filter from before and closes |
//!
//! **Applying.** A filter that parses (`teapot_core::filter::parse`, the
//! same parser `flows list` uses, so `-a` and `not a` both work) rebuilds the
//! view store through the store query API: on a worker thread
//! ([`Cmd::task`]) it counts the matches and the project's flows
//! (`flows.list --count`), lists the newest matches page by page up to the
//! store's capacity, and replaces the store's rows with them
//! (`Feed::replace`, so the flow table rebuilds without counting a gap). At
//! most one query runs; a key typed meanwhile supersedes it (the worker stops
//! at its next page) and only the newest text runs next. The UI thread does a
//! parse and a draw per key, never a pass over the rows.
//!
//! **Errors.** Text that does not parse keeps the filter in force; the bar
//! marks the offending token with carets on the row under it, with the
//! message, and the row under that gives the help (`did you mean `status`?`).
//!
//! **What other bones read.** [`App::filter`] gives the [`FilterBar`];
//! [`FilterBar::applied`] is the filter the view store holds now (its text,
//! the parsed [`Filter`], the counts, and a generation that changes each time
//! the store is rebuilt for a filter). The flow table (bn-3gx) draws the
//! store as usual and may use the applied filter for its empty-state text; a
//! source of `flows tail` (bn-1nb) restarts its tail with `applied().text`
//! when the generation changes, so rows that arrive later match too.
//!
//! **Completion.** See `overlays::completion`. Hosts are learnt from the rows
//! of every Dirty (the newest [`HARVEST_PER_DIRTY`]) and from every filter
//! query's rows; tags and sessions from a [`ValueSource`] set with
//! [`App::with_filter_values`], asked on a worker thread when the bar first
//! completes that field and again after a Dirty.
//!
//! Owner: bn-13v.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use teapot_api::commands::flows::{FlowCount, FlowRow, FlowsListArgs};
use teapot_api::registry::{CommandError, Envelope};
use teapot_core::filter::lexer::MAX_FILTER_LEN;
use teapot_core::filter::{Filter, ParseError};

use super::completion::{
    self, Candidate, Completion, ITEM, MAX_VALUES, Popover, SeenValues, ValueField, ValueSource,
};
use crate::app::actions::ActionId;
use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::bridge::Feed;
use crate::render_backend::cols::display_cols;
use crate::render_backend::input::TextInput;
use crate::render_backend::{
    Cmd, Event, Handled, Key, KeyCode, Line, Modal, MouseButton, MouseKind, Rect, Role, Span,
    Surface,
};
use crate::shell::Areas;
use crate::shell::toasts::Level;

/// The action that runs the filter again (and that the bar and its worker
/// send to say "look at the filter's state").
pub const REFRESH: ActionId = "filter.refresh";

/// The overlay's name and key context.
pub const NAME: &str = crate::app::actions::FILTER;

/// Filters kept in the history.
pub const HISTORY: usize = 64;

/// Rows per `flows.list` page (the command's own maximum).
pub const PAGE: u32 = 1_000;

/// Newest rows of a Dirty whose hosts are learnt on the UI thread. A filter
/// query learns the hosts of all its rows on its own thread.
pub const HARVEST_PER_DIRTY: usize = 1_024;

/// The label in front of the text.
const LABEL: &str = " filter: ";

/// The filter the view store holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedFilter {
    /// The text as typed; empty for "every flow".
    pub text: String,
    /// The parsed filter.
    pub filter: Filter,
    /// Changes each time the store is rebuilt for a filter.
    pub generation: u64,
    /// Flows that match (a lower bound when the count stopped early).
    pub matched: FlowCount,
    /// Flows in the project.
    pub total: FlowCount,
    /// Rows the query put in the store (at most its capacity).
    pub loaded: usize,
}

/// Where the filter's query is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Query {
    /// Nothing running.
    #[default]
    Idle,
    /// The query of this generation is running.
    Running(u64),
}

/// What the bar and the app share (the overlay holds a handle while open).
#[derive(Debug)]
struct State {
    input: TextInput,
    /// Text that should be applied next.
    wanted: Option<String>,
    /// The text the last query was started for.
    requested: Option<String>,
    query: Query,
    applied: Option<AppliedFilter>,
    /// The last query's failure.
    failure: Option<String>,
    /// The parse error of the text in the bar.
    error: Option<ParseError>,
    seen: SeenValues,
    /// Value fields to ask the [`ValueSource`] for.
    want_values: BTreeSet<ValueField>,
    /// Value fields asked since the last Dirty.
    fresh_values: BTreeSet<ValueField>,
    /// Rows in the view store, as of the last look.
    shown: usize,
    open: bool,
    /// The filter text the scope suggestion applied (bn-e3up); the bar marks
    /// it while it is still the filter in force.
    suggestion: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            input: TextInput::new(HISTORY, MAX_FILTER_LEN)
                .with_placeholder("host:example.com status:5xx  (Tab completes)"),
            wanted: None,
            requested: None,
            query: Query::Idle,
            applied: None,
            failure: None,
            error: None,
            seen: SeenValues::default(),
            want_values: BTreeSet::new(),
            fresh_values: BTreeSet::new(),
            shown: 0,
            open: false,
            suggestion: None,
        }
    }
}

impl State {
    /// The text in force: the applied filter's, or what was last asked for.
    fn current_text(&self) -> &str {
        self.requested
            .as_deref()
            .or_else(|| self.applied.as_ref().map(|a| a.text.as_str()))
            .unwrap_or("")
    }

    /// The text that is, or is about to be, in force.
    fn in_force(&self) -> &str {
        self.wanted
            .as_deref()
            .unwrap_or_else(|| self.current_text())
    }
}

/// What a worker leaves for the UI thread.
#[derive(Debug, Default)]
struct Inbox {
    outcome: Option<Outcome>,
    values: Vec<(ValueField, Result<Vec<String>, String>)>,
}

#[derive(Debug)]
struct Outcome {
    generation: u64,
    text: String,
    filter: Filter,
    /// `Ok(None)`: superseded by a newer text before it finished.
    result: Result<Option<(FlowCount, FlowCount, usize)>, CommandError>,
    hosts: Vec<String>,
}

/// The filter bar's state in the app. See the module docs.
#[derive(Default)]
pub struct FilterBar {
    state: Rc<RefCell<State>>,
    inbox: Arc<Mutex<Inbox>>,
    /// The newest generation asked for: a worker whose generation is older
    /// stops at its next page.
    latest: Arc<AtomicU64>,
    source: Option<Arc<dyn ValueSource>>,
}

impl std::fmt::Debug for FilterBar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilterBar")
            .field("state", &self.state)
            .field("latest", &self.latest)
            .finish_non_exhaustive()
    }
}

impl FilterBar {
    /// The filter the view store holds, if one was applied.
    #[must_use]
    pub fn applied(&self) -> Option<AppliedFilter> {
        self.state.borrow().applied.clone()
    }

    /// The applied filter's generation (0 before the first).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.state
            .borrow()
            .applied
            .as_ref()
            .map_or(0, |a| a.generation)
    }

    /// The filter text in force, or about to be.
    #[must_use]
    pub fn in_force(&self) -> String {
        self.state.borrow().in_force().to_owned()
    }

    /// Notes (or, with `None`, forgets) the filter text the scope suggestion
    /// applied (bn-e3up). The bar's label says "suggestion" while it is still the
    /// filter in force.
    pub fn set_suggestion(&self, text: Option<String>) {
        self.state.borrow_mut().suggestion = text;
    }

    /// Whether the filter in force is the scope suggestion's.
    #[must_use]
    pub fn suggestion_active(&self) -> bool {
        let s = self.state.borrow();
        s.suggestion.as_deref().is_some_and(|t| t == s.in_force())
    }

    /// Whether the bar is open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.state.borrow().open
    }

    /// The text in the bar.
    #[must_use]
    pub fn text(&self) -> String {
        self.state.borrow().input.value().to_owned()
    }

    /// Why the text in the bar does not parse, if it does not.
    #[must_use]
    pub fn error(&self) -> Option<ParseError> {
        self.state.borrow().error.clone()
    }

    /// Why the last query failed, if it did.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        self.state.borrow().failure.clone()
    }

    /// Whether a query is running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state.borrow().query != Query::Idle
    }

    /// The values completion offers for `field`, sorted.
    #[must_use]
    pub fn seen(&self, field: ValueField) -> Vec<String> {
        self.state
            .borrow()
            .seen
            .matching(field, "", MAX_VALUES)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Records a value seen for `field` (a view that learns a tag, say).
    pub fn learn(&self, field: ValueField, value: &str) {
        self.state.borrow_mut().seen.insert(field, value);
    }

    /// The history of filters, oldest first.
    #[must_use]
    pub fn history(&self) -> Vec<String> {
        self.state.borrow().input.history()
    }

    /// Draws the filter line in `area` while the bar is closed: the filter in
    /// force and its counts, or the last query's failure. Nothing when no
    /// filter was ever applied.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let state = self.state.borrow();
        if state.open {
            return;
        }
        let text = state.current_text();
        if state.applied.is_none() && state.failure.is_none() && state.query == Query::Idle {
            return;
        }
        let right = counts_text(&state);
        // bn-e3up: the scope suggestion's filter says so in the label.
        let suggested = state
            .suggestion
            .as_deref()
            .is_some_and(|t| t == state.in_force());
        let label = if suggested {
            Span::role(" ◇ suggestion: ", Role::Accent)
        } else {
            Span::role(LABEL, Role::Muted)
        };
        let shown = if text.is_empty() {
            Span::role("(every flow)", Role::Muted)
        } else {
            Span::role(text, Role::Text)
        };
        surface.line(area, &Line::from_spans([label, shown]));
        draw_right(surface, area, &right, state.failure.is_some());
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `1234567` as `1,234,567`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The right side of the filter line: `142 shown` (`100 shown of 142` when
/// more flows match than the table holds), the query's state, or its failure.
fn counts_text(state: &State) -> String {
    if let Some(failure) = &state.failure {
        return format!("filter failed: {failure} ");
    }
    if state.query != Query::Idle {
        return "filtering… ".to_owned();
    }
    let Some(applied) = &state.applied else {
        return String::new();
    };
    let shown = grouped(state.shown as u64);
    let mut out = format!("{shown} shown");
    if applied.matched.matched > state.shown as u64 {
        let more = if applied.matched.complete { "" } else { "+" };
        out = format!("{out} of {}{more}", grouped(applied.matched.matched));
    }
    // bn-2w4y: nothing about hidden flows here; the noise line owns that count.
    out.push(' ');
    out
}

fn draw_right(surface: &mut Surface<'_, '_>, area: Rect, text: &str, failed: bool) {
    if text.is_empty() {
        return;
    }
    let width = u16::try_from(TextInput::width_of(text)).unwrap_or(u16::MAX);
    let x = area.right().saturating_sub(width).max(area.x);
    let role = if failed { Role::Error } else { Role::Muted };
    surface.print(x, area.y, text, role.style());
}

// ---- actions ---------------------------------------------------------------

/// `f`: opens the bar on the filter in force.
pub fn open(app: &mut App) -> Cmd<Msg> {
    open_with(app, None)
}

/// `/`: opens the bar empty, for a new search.
pub fn search(app: &mut App) -> Cmd<Msg> {
    open_with(app, Some(""))
}

fn open_with(app: &mut App, text: Option<&str>) -> Cmd<Msg> {
    let state = Rc::clone(&app.filter.state);
    let mut s = state.borrow_mut();
    if s.open {
        return Cmd::None;
    }
    let before = s.current_text().to_owned();
    let start = text.unwrap_or(&before).to_owned();
    s.input.set_value(&start);
    s.error = Filter::parse(&start).err();
    s.open = true;
    drop(s);
    app.open(FilterOverlay {
        state,
        before,
        popover: false,
        selected: 0,
    });
    Cmd::None
}

/// `filter.refresh`: takes in what workers left, then starts the query the
/// bar wants (or, invoked by hand with nothing pending, runs the filter in
/// force again).
pub fn refresh(app: &mut App) -> Cmd<Msg> {
    let manual = !take_inbox(app);
    let mut cmds = Vec::new();
    let (wanted, running, fields) = {
        let mut s = app.filter.state.borrow_mut();
        let mut wanted = s.wanted.take();
        let fields: Vec<ValueField> = std::mem::take(&mut s.want_values).into_iter().collect();
        if manual && wanted.is_none() && fields.is_empty() && s.query == Query::Idle {
            wanted = Some(s.current_text().to_owned());
        }
        (wanted, s.query.clone(), fields)
    };
    for field in fields {
        cmds.push(ask_values(app, field));
    }
    if let Some(text) = wanted {
        match running {
            Query::Running(_) => {
                // Supersede the running one; this text runs when it ends.
                app.filter.latest.fetch_add(1, Ordering::SeqCst);
                app.filter.state.borrow_mut().wanted = Some(text);
            }
            Query::Idle => cmds.push(start_query(app, text)),
        }
    }
    Cmd::Batch(cmds)
}

/// Runs the filter in force again, for the current noise choice (bn-2dne).
pub fn rerun(app: &mut App) -> Cmd<Msg> {
    {
        let mut s = app.filter.state.borrow_mut();
        let text = s.current_text().to_owned();
        s.wanted = Some(text);
    }
    refresh(app)
}

/// Makes `text` the filter in force, as if typed into the bar and kept: for
/// `:flows list <filter>` (bn-fh0). The text goes into the bar's history.
///
/// # Errors
///
/// The parse error when `text` is not a filter; nothing changes then.
pub fn apply(app: &mut App, text: &str) -> Result<Cmd<Msg>, ParseError> {
    apply_with(app, text, true)
}

/// [`apply`] for a filter the app sets on its own (the scope suggestion's):
/// it does not go into the bar's history.
///
/// # Errors
///
/// The parse error when `text` is not a filter; nothing changes then.
pub fn apply_quiet(app: &mut App, text: &str) -> Result<Cmd<Msg>, ParseError> {
    apply_with(app, text, false)
}

fn apply_with(app: &mut App, text: &str, history: bool) -> Result<Cmd<Msg>, ParseError> {
    Filter::parse(text)?;
    {
        let mut s = app.filter.state.borrow_mut();
        s.input.set_value(text);
        if history {
            s.input.push_history();
        }
        s.error = None;
        s.wanted = Some(text.to_owned());
    }
    Ok(refresh(app))
}

/// After each Dirty (`App::update`): learn the hosts of the newest rows and
/// note how many rows the store holds.
pub fn on_dirty(app: &mut App) {
    let synced = app.bridge.last_synced();
    let take = synced.added.min(HARVEST_PER_DIRTY);
    let (shown, hosts) = app.bridge.with_store(|store| {
        let rows = store.rows();
        let hosts: Vec<String> = rows[rows.len().saturating_sub(take)..]
            .iter()
            .filter_map(|r| r.host.clone())
            .collect();
        (rows.len(), hosts)
    });
    let mut s = app.filter.state.borrow_mut();
    s.shown = shown;
    for host in &hosts {
        s.seen.insert(ValueField::Host, host);
    }
    // Tags and sessions may have changed: ask again when next completed.
    s.fresh_values.clear();
}

/// Takes what workers left. True when there was something.
fn take_inbox(app: &mut App) -> bool {
    let (outcome, values) = {
        let mut inbox = lock(&app.filter.inbox);
        (inbox.outcome.take(), std::mem::take(&mut inbox.values))
    };
    let any = outcome.is_some() || !values.is_empty();
    let mut toast = None;
    {
        let mut s = app.filter.state.borrow_mut();
        for (field, result) in values {
            match result {
                Ok(list) => {
                    for v in &list {
                        s.seen.insert(field, v);
                    }
                }
                Err(e) => tracing::warn!(field = field.name(), "completion values: {e}"),
            }
        }
        if let Some(outcome) = outcome {
            s.query = Query::Idle;
            if outcome.generation != app.filter.latest.load(Ordering::SeqCst) {
                return any;
            }
            for host in &outcome.hosts {
                s.seen.insert(ValueField::Host, host);
            }
            match outcome.result {
                Ok(Some((matched, total, loaded))) => {
                    s.failure = None;
                    s.shown = loaded;
                    s.applied = Some(AppliedFilter {
                        text: outcome.text,
                        filter: outcome.filter,
                        generation: outcome.generation,
                        matched,
                        total,
                        loaded,
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    let text = e.message().to_owned();
                    toast = Some(format!("filter: {text}"));
                    s.failure = Some(text);
                    s.requested = s.applied.as_ref().map(|a| a.text.clone());
                }
            }
        }
    }
    if let Some(text) = toast {
        app.toast(Level::Error, &text);
    }
    any
}

fn start_query(app: &App, text: String) -> Cmd<Msg> {
    let filter = match Filter::parse(&text) {
        Ok(f) => f,
        // The bar only asks for text that parses; a hand-run refresh of an
        // applied filter parses too.
        Err(e) => {
            tracing::warn!("filter does not parse: {e}");
            return Cmd::None;
        }
    };
    let Some(client) = app.client.clone() else {
        let mut s = app.filter.state.borrow_mut();
        s.failure = Some("no engine is connected".to_owned());
        s.requested = Some(text);
        return Cmd::None;
    };
    let generation = app.filter.latest.fetch_add(1, Ordering::SeqCst) + 1;
    {
        let mut s = app.filter.state.borrow_mut();
        s.query = Query::Running(generation);
        s.requested = Some(text.clone());
        s.failure = None;
    }
    let job = Job {
        client,
        certified_source: app.certified_source(),
        publish_preview: !app.has_tail_filter(),
        feed: app.bridge.feed(),
        capacity: app
            .bridge
            .with_store(crate::bridge::store::ViewStore::capacity),
        latest: Arc::clone(&app.filter.latest),
        inbox: Arc::clone(&app.filter.inbox),
        generation,
        text,
        filter,
        hide_noise: app.noise().hiding(),
    };
    Cmd::task(move || {
        job.run();
        Msg::Action(REFRESH)
    })
}

fn ask_values(app: &App, field: ValueField) -> Cmd<Msg> {
    let Some(source) = app.filter.source.clone() else {
        return Cmd::None;
    };
    app.filter.state.borrow_mut().fresh_values.insert(field);
    let inbox = Arc::clone(&app.filter.inbox);
    Cmd::task(move || {
        let result = source.values(field, MAX_VALUES);
        lock(&inbox).values.push((field, result));
        Msg::Action(REFRESH)
    })
}

/// One filter query, run on a worker thread.
struct Job {
    client: SharedClient,
    certified_source: Option<Arc<crate::app::attach::CertifiedSource>>,
    publish_preview: bool,
    feed: Feed,
    capacity: usize,
    latest: Arc<AtomicU64>,
    inbox: Arc<Mutex<Inbox>>,
    generation: u64,
    text: String,
    filter: Filter,
    /// Noise is hidden beneath `text` (bn-2dne).
    hide_noise: bool,
}

impl Job {
    fn superseded(&self) -> bool {
        self.latest.load(Ordering::SeqCst) != self.generation
    }

    fn run(self) {
        let mut hosts = BTreeSet::new();
        let result = self.rebuild(&mut hosts);
        let outcome = Outcome {
            generation: self.generation,
            text: self.text,
            filter: self.filter,
            result,
            hosts: hosts.into_iter().collect(),
        };
        lock(&self.inbox).outcome = Some(outcome);
    }

    /// The filter terms to ask for: the text with noise hidden beneath it
    /// when that is on (bn-2dne).
    fn terms(&self) -> Vec<String> {
        crate::views::flows::noise::effective(&self.text, self.hide_noise)
            .into_iter()
            .collect()
    }

    fn call(&self, args: &FlowsListArgs) -> Result<Envelope, CommandError> {
        let args = serde_json::to_value(args)
            .map_err(|e| CommandError::system("internal", e.to_string()))?;
        self.client.call(&Call::new("flows.list", args))
    }

    fn count(&self, filter: Vec<String>) -> Result<FlowCount, CommandError> {
        let envelope = self.call(&FlowsListArgs {
            filter,
            limit: PAGE,
            count: true,
            ..FlowsListArgs::default()
        })?;
        teapot_api::registry::from_wire(envelope.value).map_err(|e| bad_reply(&e))
    }

    #[allow(
        clippy::type_complexity,
        reason = "private: matched, total and rows loaded, or None when superseded"
    )]
    fn rebuild(
        &self,
        hosts: &mut BTreeSet<String>,
    ) -> Result<Option<(FlowCount, FlowCount, usize)>, CommandError> {
        if let Some(source) = &self.certified_source
            && let Some(ticket) = source.fenced_ticket(std::time::Duration::from_millis(200))
            && let Some(selected) = crate::bridge::certified_filter::narrow(
                self.terms().first().map_or("", String::as_str),
                &ticket.rows,
            )
        {
            if self.superseded() {
                return Ok(None);
            }
            for row in &selected {
                if let Some(host) = &row.host
                    && hosts.len() < MAX_VALUES
                {
                    hosts.insert(host.clone());
                }
            }
            let count = |n: usize| {
                let n = u64::try_from(n).unwrap_or(u64::MAX);
                FlowCount {
                    matched: n,
                    at_most: n,
                    complete: true,
                }
            };
            // The tail loader performs the guarded view publication after it
            // subscribes, and reconciles changes through its own fence.
            return Ok(Some((
                count(selected.len()),
                count(ticket.rows.len()),
                selected.len().min(self.capacity),
            )));
        }
        let matched = self.count(self.terms())?;
        let total = if self.terms().is_empty() {
            matched
        } else {
            self.count(Vec::new())?
        };
        let mut rows: Vec<FlowRow> = Vec::new();
        let mut after: Option<String> = None;
        while rows.len() < self.capacity {
            if self.superseded() {
                return Ok(None);
            }
            let want = u32::try_from(self.capacity - rows.len())
                .unwrap_or(PAGE)
                .min(PAGE);
            let envelope = self.call(&FlowsListArgs {
                filter: self.terms(),
                limit: want,
                after: after.clone(),
                ..FlowsListArgs::default()
            })?;
            let next = next_page(&envelope);
            let page: Vec<FlowRow> =
                teapot_api::registry::from_wire(envelope.value).map_err(|e| bad_reply(&e))?;
            let got = page.len();
            for row in &page {
                if let Some(h) = &row.host
                    && hosts.len() < MAX_VALUES
                {
                    hosts.insert(h.clone());
                }
            }
            rows.extend(page);
            match next {
                Some(cursor) if got > 0 => after = Some(cursor),
                _ => break,
            }
        }
        if self.superseded() {
            return Ok(None);
        }
        // Pages are newest first; the store is oldest first.
        rows.reverse();
        let loaded = rows.len();
        // Attached views publish through the generation-guarded tail loader;
        // a superseded preview must not overwrite that view.
        if self.publish_preview {
            self.feed.replace(rows);
        }
        Ok(Some((matched, total, loaded)))
    }
}

fn bad_reply(e: &serde_json::Error) -> CommandError {
    CommandError::system(
        "bad-reply",
        format!("flows.list answered something else: {e}"),
    )
}

/// The cursor of the `next-page` advice (`after <cursor>`), if any.
fn next_page(envelope: &Envelope) -> Option<String> {
    envelope
        .advice
        .iter()
        .find(|a| a.kind == "next-page")
        .and_then(|a| a.message.strip_prefix("after "))
        .map(str::to_owned)
}

impl App {
    /// The filter bar: the filter in force and the bar's state.
    #[must_use]
    pub const fn filter(&self) -> &FilterBar {
        &self.filter
    }

    /// Asks `source` for the tags and sessions completion offers.
    #[must_use]
    pub fn with_filter_values(mut self, source: impl ValueSource + 'static) -> Self {
        self.filter.source = Some(Arc::new(source));
        self
    }
}

// ---- the overlay -----------------------------------------------------------

/// The open bar, on the overlay stack.
struct FilterOverlay {
    state: Rc<RefCell<State>>,
    /// The text in force when the bar opened (Escape puts it back).
    before: String,
    /// The completion list is shown.
    popover: bool,
    selected: usize,
}

impl FilterOverlay {
    fn completion(state: &State, forced: bool) -> Option<Completion> {
        completion::complete(
            state.input.value(),
            state.input.cursor_byte(),
            &state.seen,
            forced,
        )
    }

    /// The text changed: parse it, show completion, ask for it to be applied.
    fn changed(&mut self) -> Handled<Msg> {
        let mut s = self.state.borrow_mut();
        let text = s.input.value().to_owned();
        self.selected = 0;
        let completion = Self::completion(&s, false);
        self.popover = completion
            .as_ref()
            .is_some_and(|c| !c.items.is_empty() || c.field.is_some());
        let ask = completion
            .and_then(|c| c.field)
            .filter(|f| *f != ValueField::Host && !s.fresh_values.contains(f));
        if let Some(field) = ask {
            s.want_values.insert(field);
        }
        let mut emit = ask.is_some();
        match Filter::parse(&text) {
            Ok(_) => {
                s.error = None;
                if s.current_text() != text {
                    s.wanted = Some(text);
                    emit = true;
                }
            }
            Err(e) => s.error = Some(e),
        }
        drop(s);
        if emit {
            Handled::Emit(Msg::Action(REFRESH))
        } else {
            Handled::Consumed
        }
    }

    fn accept(&mut self, forced: bool) -> Handled<Msg> {
        let picked = {
            let s = self.state.borrow();
            Self::completion(&s, forced).and_then(|c| {
                let i = self.selected.min(c.items.len().saturating_sub(1));
                c.items.get(i).map(|cand| c.apply(s.input.value(), cand).0)
            })
        };
        let Some(text) = picked else {
            return Handled::Consumed;
        };
        // The cursor goes to the end of the line (text after the cursor, if
        // it had been moved back, is kept).
        self.state.borrow_mut().input.set_value(&text);
        self.changed()
    }

    fn items(&self) -> Vec<Candidate> {
        let s = self.state.borrow();
        Self::completion(&s, false).map_or_else(Vec::new, |c| c.items)
    }

    fn close(&self, restore: bool) -> Handled<Msg> {
        let mut s = self.state.borrow_mut();
        s.open = false;
        s.error = None;
        if restore {
            s.input.set_value(&self.before);
            if s.current_text() != self.before {
                s.wanted = Some(self.before.clone());
                return Handled::CloseWith(Msg::Action(REFRESH));
            }
            return Handled::Close;
        }
        s.input.push_history();
        Handled::Close
    }
}

impl Modal<Msg> for FilterOverlay {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) => self.key(*key, event),
            Event::Paste(_) => {
                let changed = self.state.borrow_mut().input.handle(event);
                if changed {
                    self.changed()
                } else {
                    Handled::Consumed
                }
            }
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
                Some(hit) if hit.target == ITEM => {
                    self.selected = hit.index;
                    self.accept(false)
                }
                _ => Handled::Consumed,
            },
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let areas = Areas::of(screen, false);
        let s = self.state.borrow();
        let line = areas.filter;
        surface.fill(line, Role::Text.style());
        surface.fill(areas.status, Role::Text.style());
        surface.fill(areas.footer, Role::Text.style());
        let right = counts_text(&s);
        let right_w = u16::try_from(TextInput::width_of(&right)).unwrap_or(0);
        let label_w = u16::try_from(display_cols(LABEL)).unwrap_or(0);
        surface.print(line.x, line.y, LABEL, Role::Accent.style());
        let input_w = line
            .width
            .saturating_sub(label_w)
            .saturating_sub(right_w + 1);
        let input_area = Rect::new(line.x + label_w, line.y, input_w, 1);
        s.input.draw(surface, input_area);
        draw_right(surface, line, &right, s.failure.is_some());

        if let Some(error) = &s.error {
            let text = s.input.value();
            let start = error.span.start.min(text.len());
            let marked = error.span.slice(text);
            let carets = TextInput::width_of(marked).max(1);
            let column = s.input.column_of(input_area, start);
            if let Some(col) = column {
                surface.print(
                    col,
                    areas.status.y,
                    &"^".repeat(carets),
                    Role::Error.style(),
                );
            }
            let x = column.map_or(input_area.x, |col| {
                col.saturating_add(u16::try_from(carets).unwrap_or(0))
                    .saturating_add(1)
            });
            let message = format!("{}", error.kind);
            surface.print(x, areas.status.y, &message, Role::Error.style());
            if let Some(help) = error.kind.help() {
                let help = format!("   help: {help}");
                surface.print(areas.footer.x, areas.footer.y, &help, Role::Muted.style());
            }
        } else {
            surface.print(
                areas.footer.x,
                areas.footer.y,
                " Enter keep  Esc cancel  Tab complete  Up/Down history",
                Role::Muted.style(),
            );
        }

        if self.popover
            && let Some(c) = Self::completion(&s, false)
        {
            let mut popover = Popover::new(c.items.clone());
            popover.select(self.selected);
            let x = s
                .input
                .column_of(input_area, c.replace.start)
                .unwrap_or(input_area.x);
            popover.draw(surface, line, x.saturating_sub(1));
        }
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Tab".to_owned(), "complete"),
            ("Enter".to_owned(), "apply"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}

impl FilterOverlay {
    fn key(&mut self, key: Key, event: &Event) -> Handled<Msg> {
        if key == Key::ctrl('u') {
            self.state.borrow_mut().input.set_value("");
            let changed = self.changed();
            self.popover = false;
            return changed;
        }
        let count = self.items().len();
        match key.code {
            KeyCode::Esc if self.popover && count > 0 => {
                self.popover = false;
                Handled::Consumed
            }
            KeyCode::Esc => self.close(true),
            KeyCode::Enter => {
                if self.state.borrow().error.is_some() {
                    return Handled::Consumed;
                }
                // Each change was applied as it was typed (or is waiting for
                // the running query): Enter only keeps it.
                self.close(false)
            }
            KeyCode::Tab => {
                if self.popover && count > 0 {
                    self.accept(false)
                } else {
                    let forced = {
                        let s = self.state.borrow();
                        Self::completion(&s, true).map_or(0, |c| c.items.len())
                    };
                    match forced {
                        0 => Handled::Consumed,
                        1 => self.accept(true),
                        _ => {
                            self.popover = true;
                            self.selected = 0;
                            // An empty word lists every field.
                            Handled::Consumed
                        }
                    }
                }
            }
            KeyCode::BackTab | KeyCode::Up if self.popover && count > 0 => {
                self.selected = (self.selected + count - 1) % count;
                Handled::Consumed
            }
            KeyCode::Down if self.popover && count > 0 => {
                self.selected = (self.selected + 1) % count;
                Handled::Consumed
            }
            _ => {
                let changed = self.state.borrow_mut().input.handle(event);
                if changed {
                    let h = self.changed();
                    // History recall does not pop the list up.
                    if matches!(key.code, KeyCode::Up | KeyCode::Down) {
                        self.popover = false;
                    }
                    h
                } else {
                    Handled::Consumed
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers every `flows.list` with an exact count of 1 or one row, and
    /// supersedes the job's generation on its first page.
    struct Racing {
        latest: Arc<AtomicU64>,
        pages: Arc<AtomicU64>,
    }

    impl crate::app::client::CommandClient for Racing {
        fn invoke(
            &mut self,
            call: &Call,
            _items: &mut (dyn teapot_api::registry::ItemSink + Send),
        ) -> Result<Envelope, CommandError> {
            let args: FlowsListArgs =
                teapot_api::registry::from_wire(call.args.clone()).expect("flows.list args");
            let value = if args.count {
                serde_json::json!({"matched": 1, "at_most": 1, "complete": true})
            } else {
                // A newer text arrives while this page is read.
                self.pages.fetch_add(1, Ordering::SeqCst);
                self.latest.fetch_add(1, Ordering::SeqCst);
                serde_json::json!([{"id": 1, "state": "complete", "started_at": "", "websocket": false}])
            };
            let advice = vec![teapot_api::registry::Advice::new(
                teapot_api::registry::AdviceLevel::Info,
                "next-page",
                "after 1",
            )];
            Ok(Envelope {
                key: "flows".into(),
                value,
                advice,
                exit: teapot_api::registry::Exit::Success,
            })
        }
    }

    #[test]
    fn a_superseded_query_stops_at_its_next_page_and_leaves_the_store() {
        let (bridge, feed) = crate::bridge::Bridge::new(10_000);
        feed.commit(vec![
            teapot_api::registry::from_wire(
                serde_json::json!({"id": 9, "state": "complete", "started_at": "", "websocket": false}),
            )
            .expect("row"),
        ]);
        let latest = Arc::new(AtomicU64::new(1));
        let pages = Arc::new(AtomicU64::new(0));
        let inbox = Arc::new(Mutex::new(Inbox::default()));
        let job = Job {
            client: SharedClient::new(Racing {
                latest: Arc::clone(&latest),
                pages: Arc::clone(&pages),
            }),
            certified_source: None,
            publish_preview: true,
            feed,
            capacity: 10_000,
            latest,
            inbox: Arc::clone(&inbox),
            generation: 1,
            text: "host:a".into(),
            filter: Filter::parse("host:a").expect("parses"),
            hide_noise: false,
        };
        job.run();
        let outcome = lock(&inbox).outcome.take().expect("an outcome");
        assert!(matches!(outcome.result, Ok(None)), "superseded");
        assert_eq!(
            pages.load(Ordering::SeqCst),
            1,
            "one page, not ten thousand"
        );
        assert_eq!(bridge.rows().len(), 1);
        assert_eq!(bridge.rows()[0].id, 9, "the store was not replaced");
    }

    #[test]
    fn numbers_are_grouped() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(142), "142");
        assert_eq!(grouped(1_208), "1,208");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn the_counts_say_shown_and_how_many_match_and_nothing_about_hidden() {
        let count = |n| FlowCount {
            matched: n,
            at_most: n,
            complete: true,
        };
        let mut state = State {
            shown: 142,
            ..State::default()
        };
        state.applied = Some(AppliedFilter {
            text: "status:5xx".into(),
            filter: Filter::parse("status:5xx").expect("parses"),
            generation: 1,
            matched: count(142),
            total: count(1_350),
            loaded: 142,
        });
        assert_eq!(counts_text(&state), "142 shown ");
        state.shown = 100;
        assert_eq!(counts_text(&state), "100 shown of 142 ");
        state.query = Query::Running(2);
        assert_eq!(counts_text(&state), "filtering… ");
    }
}
