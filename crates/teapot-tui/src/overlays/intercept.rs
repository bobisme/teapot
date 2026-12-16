//! Intercept in the TUI: the switch, the rules, the queue and the editor.
//!
//! Rules come from the selection or the filter; the editor forwards a paused
//! request or response, unchanged or edited, or drops it (plan 3.1, 4, 6.5,
//! 10.1).
//!
//! # Everything goes through the registry
//!
//! Every read and every decision is a registry command sent by the command
//! client on a [`Cmd::task`] worker, the calls `teapot intercept ...` makes:
//! `intercept.status`, `intercept.on`/`.off`, `intercept.rules.list`/`.add`/
//! `.remove`, `intercept.queue.list`/`.show`/`.resume`/`.drop`. The TUI never
//! touches the engine's queue, the store or the network, so the policy
//! lock, the scope, the pass, the stop and the audit log treat a key press
//! exactly as they treat the CLI, and the CLI sees the same queue.
//!
//! # Reading the queue
//!
//! The flow stream carries the engine's intercept events (bn-s1oc: `flows
//! tail --intercept`, in order with the flows, a held flow's after its store
//! commit). Each one is a notice, never the queue: the bridge puts a held
//! flow's row in the table (state `intercepted`, marked `‖`), turns a
//! released one `live`, and raises a Dirty. On that Dirty the TUI reads the
//! switch and the queue again ([`POLL`]), as it does on attach (the first
//! tick), after each of its own decisions, and on every Dirty that changes
//! which rows are in state `intercepted`. So a pause, resume or drop by any
//! client shows within one frame. The notices are lossy (one Dirty however
//! many arrive, and a stream gap counts as one), so the queue as read is the
//! truth: after each read the paused rows are made to agree with it
//! ([`Feed::settle_paused`](crate::bridge::Feed::settle_paused)), so no row
//! says paused for a flow the queue does not hold. A read every
//! [`POLL_EVERY`] remains as a fallback ([`set_poll_every`]). The rules are
//! read with them while the queue overlay is open. A newly paused flow is a
//! toast and the header's count ([`App::set_intercept`]).
//!
//! `Enter` on a paused row of the flow table opens the editor on it
//! ([`edit_row`]).
//!
//! # Keys
//!
//! `i` opens the queue overlay. There, `Enter` opens the editor on the paused
//! message under the cursor, `f` forwards it unchanged (it stays a relayed
//! request), `d` drops it, `F` forwards every paused flow unchanged (asks
//! first), `i` turns intercepting on or off, `a` offers a rule made from the
//! filter in force or else the selected flow's host and path (asks first),
//! `A` opens the rule field, `Tab` moves to the rules list, where `d`
//! removes a rule (asks first). Turning intercepting on with no rule offers
//! one the same way.
//!
//! # The rule field (bn-18jx)
//!
//! `A` (or `a` when there is nothing to offer) opens a one-line field over
//! the queue overlay's footer. The text is checked with the filter parser as
//! it is typed, and a problem is marked under its token. Enter adds exactly
//! one rule (`intercept.rules.add`) when the text parses and does nothing
//! otherwise; Escape closes the field and adds nothing. Tab puts in the rule
//! `a` would offer. The outcome is the overlay's banner and the rules list,
//! read again at once; a refusal stays in the field with the text kept.
//!
//! # The editor
//!
//! The text is the paused request (or response) as `intercept queue show`
//! gives it: start line, headers, a blank line, the body. It is edited with
//! [`RequestText`] (bn-14o's widget) and every line is drawn through
//! `body::escape_line`. A body that is not UTF-8 (`*_body_base64` set) is
//! not editable as text, and the editor says so and how to forward or drop
//! it instead.
//!
//! `Ctrl+S` forwards it. Unchanged text is a plain `resume` (the flow stays
//! relayed). Edited text goes as `resume` with `request` (or `response`) set
//! to the text, after a `dry_run` of the same call: an edited request is
//! teapot's own (provenance `originated`), so the scope and the pass judge
//! it. A content edit spends no unit of the pass; an edit of the destination
//! (an absolute target naming a new destination) spends one, and the footer
//! says so before the key is pressed (decided 2026-11-19). A response edit
//! needs neither.
//!
//! An out-of-scope refusal leaves the flow paused and opens the dialog "Add
//! <host> to scope and send?" ([`scope::offer_add_and_send`]); yes adds the
//! host and forwards the same text, Escape adds and sends nothing, and the
//! flow stays paused for another try. Other refusals are shown inline with
//! their fix. The stop key (`Ctrl+X`) works with the editor open: the app
//! handles it before any overlay.
//!
//! Owner: bn-317.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::intercept::{
    InterceptDirection, InterceptRuleRow, InterceptStatus, PausedDetail, PausedRow,
    QueueResumeReceipt,
};
use teapot_api::commands::intercept_ws::PausedWsRow;
use teapot_api::registry::CommandError;
use teapot_core::filter::ParseError;
use teapot_core::scope::OutOfScope;

use crate::app::actions::{self, ActionId};
use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::overlays::request_editor::{
    BannerLayout, FIX_PREFIX, RequestText, escaped, fix_host, retarget_host,
};
use crate::overlays::{help, scope};
use crate::render_backend::cols::display_cols;
use crate::render_backend::input::TextInput;
use crate::render_backend::keys::{Chord, Keys};
use crate::render_backend::{
    Cmd, Confirm, Event, Handled, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface,
};
use crate::shell::header::Intercept;
use crate::shell::toasts::Level;

/// The keymap context of the intercept editor (the queue overlay's is
/// [`actions::INTERCEPT`]).
pub const EDIT: &str = "intercept-edit";
/// The hit target of the editor's text (bn-dok4): a click puts the cursor,
/// the wheel scrolls.
pub const TEXT: &str = "intercept-edit.text";

/// The action a worker answers with: takes in what it left.
pub const REFRESH: ActionId = "intercept.refresh";
/// Reads the switch, the queue and the rules again.
pub const POLL: ActionId = "intercept.poll";
/// The scope dialog added the host: forwards the text that was refused.
pub const SEND_CONFIRMED: ActionId = "intercept.send-confirmed";
/// The dialog's yes to forwarding every paused flow.
pub const FORWARD_ALL_CONFIRMED: ActionId = "intercept.forward-all-confirmed";
/// The dialog's yes to adding the offered rule.
pub const RULE_CONFIRMED: ActionId = "intercept.rule-confirmed";
/// The dialog's yes to removing a rule.
pub const RULE_REMOVE_CONFIRMED: ActionId = "intercept.rule-remove-confirmed";
/// Enter in the rule field: adds the typed rule (bn-18jx).
pub const RULE_SUBMIT: ActionId = "intercept.rule-submit";

/// Most characters the rule field takes.
const MAX_RULE_LEN: usize = 1024;

/// How often the queue is read again while nothing else asks for it: a
/// fallback, since the flow stream's notices ask at once (bn-s1oc).
pub const POLL_EVERY: Duration = Duration::from_secs(2);

/// Units of the pass's `requests` ceiling an edit of the destination takes
/// (a content edit takes none; decided 2026-11-19).
pub const UNITS_PER_REDIRECT: u64 = 1;

/// Paused flows a single poll toasts one by one; more are one toast.
const TOAST_EACH: usize = 3;

// ---- the shared state ----------------------------------------------------------

/// Which message of a flow is paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Request,
    Response,
}

impl Direction {
    fn of(row: &PausedRow) -> Self {
        if row.direction == "response" {
            Self::Response
        } else {
            Self::Request
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// What an edit costs, as the footer says before the key is pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cost {
    /// The text is as paused: forwarded unchanged, still relayed.
    Unchanged,
    /// A content edit: originated, judged by the scope and the pass, no unit.
    Content,
    /// The destination changed: originated, and one unit of the pass.
    Destination,
}

/// The target in a request line, for the same retargeting rule as the engine.
fn target(text: &str) -> Option<&[u8]> {
    text.lines()
        .next()?
        .split_whitespace()
        .nth(1)
        .map(str::as_bytes)
}

/// The cost of sending `text` in place of the paused `original`.
#[must_use]
pub fn cost(
    original: &str,
    text: &str,
    response: bool,
    current: Option<&teapot_core::flow::Destination>,
) -> Cost {
    if original == text {
        Cost::Unchanged
    } else if !response
        && teapot_core::flow::Destination::retargeted(target(original), target(text))
            .is_some_and(|to| Some(&to) != current)
    {
        Cost::Destination
    } else {
        Cost::Content
    }
}

/// The text the editor starts with for a paused message: the head one line
/// per line, a blank line, the body.
///
/// # Errors
///
/// Why it cannot be edited as text: the body is not UTF-8, or a paused
/// response has no head.
pub fn held_text(detail: &PausedDetail) -> Result<String, String> {
    let id = detail.row.id;
    let (head, body, binary) = if Direction::of(&detail.row) == Direction::Response {
        let Some(head) = detail.response_head.as_deref() else {
            return Err(format!("paused flow {id} has no response head to edit"));
        };
        (
            head,
            detail.response_body.as_deref(),
            detail.response_body_base64.is_some(),
        )
    } else {
        (
            detail.request_head.as_str(),
            detail.request_body.as_deref(),
            detail.request_body_base64.is_some(),
        )
    };
    if binary {
        let what = Direction::of(&detail.row).word();
        return Err(format!(
            "the paused {what}'s body is not UTF-8 text, so it cannot be edited here: \
             Esc, then f forwards it unchanged or d drops it; \
             `teapot intercept queue resume {id} --body @FILE` replaces it"
        ));
    }
    let mut lines: Vec<&str> = head
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return Err(format!("paused flow {id} has no head to edit"));
    }
    let mut text = lines.join("\n");
    text.push_str("\n\n");
    text.push_str(body.unwrap_or(""));
    Ok(text)
}

/// The filter of a rule made from a flow's host and path, if both can be
/// written in the filter language.
#[must_use]
pub fn rule_from(host: &str, path: Option<&str>) -> Option<String> {
    let plain = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~/%:[]".contains(c))
    };
    if !plain(host) {
        return None;
    }
    let mut filter = format!("host:{host}");
    if let Some(path) = path.filter(|p| *p != "/" && plain(p)) {
        let _ = write!(filter, " path:{path}");
    }
    teapot_core::filter::parse(&filter)
        .is_ok()
        .then_some(filter)
}

/// What a worker leaves for the UI thread.
#[derive(Debug)]
enum Arrival {
    /// The switch, the queue and the rules.
    Polled {
        status: Result<InterceptStatus, CommandError>,
        queue: Result<Vec<PausedRow>, CommandError>,
        /// Read only while the queue overlay is open.
        rules: Option<Result<Vec<InterceptRuleRow>, CommandError>>,
        websocket: Option<Vec<PausedWsRow>>,
    },
    /// A decision or a change from the queue overlay.
    Did {
        what: String,
        result: Result<Value, CommandError>,
        /// Offer a rule when this was `on` and there is none.
        offer_rule: bool,
    },
    /// The paused message to edit.
    Loaded {
        hold: u64,
        result: Result<Box<PausedDetail>, CommandError>,
    },
    /// The editor's forward finished.
    Sent {
        hold: u64,
        text: Option<String>,
        result: Result<Box<QueueResumeReceipt>, CommandError>,
    },
    /// The rule typed in the rule field was sent (bn-18jx).
    RuleAdded {
        filter: String,
        result: Result<Value, CommandError>,
    },
}

/// The rule field (bn-18jx): `A` opens it in the queue overlay; the text is
/// checked with the filter parser as it is typed, Enter adds exactly one
/// rule, Escape closes it and adds nothing.
#[derive(Debug)]
struct RuleField {
    input: TextInput,
    /// Why the text cannot be a rule, shown under it.
    problem: Option<RuleProblem>,
    /// The rule `a` would offer (the filter in force or the selected flow),
    /// put in by Tab while the field is empty.
    suggestion: Option<String>,
    /// The add is on its way: a second Enter sends nothing.
    sending: bool,
    /// What the engine said when it refused the rule.
    refused: Option<String>,
}

/// What is wrong with the text in the rule field.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RuleProblem {
    /// Nothing is typed.
    Empty,
    /// The filter parser's error.
    Parse(ParseError),
}

impl RuleField {
    fn new(suggestion: Option<String>) -> Self {
        Self {
            input: TextInput::new(0, MAX_RULE_LEN)
                .with_placeholder("a filter, e.g. host:app.example.test method:POST"),
            problem: Some(RuleProblem::Empty),
            suggestion,
            sending: false,
            refused: None,
        }
    }

    /// Checks the text again with the filter parser the engine uses.
    fn check(&mut self) {
        self.refused = None;
        self.problem = check_rule(self.input.value()).err();
    }
}

/// The filter a rule is added with, or why the text cannot be one. `-` is
/// the CLI's word for no filter (in-scope traffic).
fn check_rule(text: &str) -> Result<String, RuleProblem> {
    let text = text.trim();
    if text.is_empty() {
        return Err(RuleProblem::Empty);
    }
    if text == "-" {
        return Ok(text.to_owned());
    }
    teapot_core::filter::parse(text).map_err(RuleProblem::Parse)?;
    Ok(text.to_owned())
}

type Inbox = Arc<Mutex<Vec<Arrival>>>;

fn lock(inbox: &Mutex<Vec<Arrival>>) -> MutexGuard<'_, Vec<Arrival>> {
    inbox.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One registry call, its result read as the type given (the crate has no
/// `serde` of its own to name the bound with). Blocks: call it on a worker.
macro_rules! call {
    ($client:expr, $command:expr, $args:expr $(,)?) => {
        call_value($client, $command, $args).and_then(|value| {
            teapot_api::registry::from_wire(value).map_err(|e| {
                CommandError::system(
                    "bad-reply",
                    format!("{} answered something else: {e}", $command),
                )
            })
        })
    };
}

/// One registry call, its result as JSON. Blocks: call it on a worker.
fn call_value(client: &SharedClient, command: &str, args: Value) -> Result<Value, CommandError> {
    Ok(client.call(&Call::new(command, args))?.value)
}

/// Which list of the queue overlay has the keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Pane {
    #[default]
    Queue,
    Rules,
    WebSocket,
}

/// The open editor.
#[derive(Debug)]
struct Editor {
    hold: u64,
    flow: Option<u64>,
    direction: Direction,
    /// `scheme://host:port` the paused request goes to.
    target: String,
    /// The text it started with; `None` until loaded.
    original: Option<String>,
    failure: Option<String>,
    text: RequestText,
    cost: Cost,
    banner: Vec<(Role, String)>,
    sending: bool,
    /// A refused text waiting on the scope dialog.
    pending: Option<String>,
    /// Which opening of the editor this is (bn-e3up): a scope dialog's yes
    /// forwards only into the same hold of the same opening.
    generation: u64,
    keys: Keys<ActionId>,
    footer: Vec<(String, &'static str)>,
}

impl Editor {
    fn recost(&mut self) {
        if let Some(original) = &self.original {
            self.cost = cost(
                original,
                &self.text.text(),
                self.direction == Direction::Response,
                teapot_core::flow::Destination::of_absolute_target(self.target.as_bytes()).as_ref(),
            );
        }
    }
}

/// The intercept state the app keeps: the switch, the queue and the rules as
/// last read, the open editor. Cheap to clone (one shared cell; UI thread
/// only).
#[derive(Debug, Clone, Default)]
pub struct InterceptHandle(Rc<RefCell<State>>);

#[derive(Debug, Default)]
struct State {
    /// The number of the last editor opened (bn-e3up).
    generations: u64,
    status: Option<InterceptStatus>,
    queue: Vec<PausedRow>,
    rules: Vec<InterceptRuleRow>,
    /// Paused flows already announced; `None` before the first read.
    known: Option<BTreeSet<u64>>,
    /// Stored flows in state `intercepted` at the last Dirty.
    intercepted: BTreeSet<u64>,
    /// The bridge's intercept notices at the last Dirty (bn-s1oc).
    notices: u64,
    /// The fallback read's period; `None`: [`POLL_EVERY`].
    poll_every: Option<Duration>,
    polling: bool,
    again: bool,
    /// The queue overlay is open (the rules are read only then).
    showing: bool,
    since_poll: Option<Duration>,
    cursor: usize,
    rule_cursor: usize,
    websocket_queue: Vec<PausedWsRow>,
    websocket_cursor: usize,
    pane: Pane,
    /// The last decision's outcome, under the status line.
    banner: Option<(Role, String)>,
    /// What a dialog was asked about.
    offered_rule: Option<String>,
    remove_rule: Option<u32>,
    forward_all: Option<Vec<u64>>,
    /// The open rule field (bn-18jx).
    rule_field: Option<RuleField>,
    editor: Option<Editor>,
    inbox: Inbox,
}

impl InterceptHandle {
    fn borrow(&self) -> std::cell::Ref<'_, State> {
        self.0.borrow()
    }

    fn borrow_mut(&self) -> std::cell::RefMut<'_, State> {
        self.0.borrow_mut()
    }

    /// The paused flows as last read, oldest first.
    #[must_use]
    pub fn queue(&self) -> Vec<PausedRow> {
        self.borrow().queue.clone()
    }

    /// The switch as last read.
    #[must_use]
    pub fn enabled(&self) -> Option<bool> {
        self.borrow().status.as_ref().map(|s| s.enabled)
    }

    /// The open editor's text, if the editor is open and loaded.
    #[must_use]
    pub fn editor_text(&self) -> Option<String> {
        self.borrow()
            .editor
            .as_ref()
            .filter(|e| e.original.is_some())
            .map(|e| e.text.text())
    }

    /// What the open editor's forward would cost.
    #[must_use]
    pub fn editor_cost(&self) -> Option<Cost> {
        self.borrow().editor.as_ref().map(|e| e.cost)
    }
}

/// The app's intercept state (for tests and other views).
#[must_use]
pub fn handle(app: &App) -> InterceptHandle {
    app.intercept.clone()
}

// ---- reading the queue ---------------------------------------------------------

/// Starts a read of the switch, the queue and the rules, unless one runs
/// (then one more follows it).
fn start_poll(app: &App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let mut s = app.intercept.borrow_mut();
    s.since_poll = Some(Duration::ZERO);
    if s.polling {
        s.again = true;
        return Cmd::None;
    }
    s.polling = true;
    let inbox = Arc::clone(&s.inbox);
    let showing = s.showing;
    let websocket = showing && s.pane == Pane::WebSocket;
    Cmd::task(move || {
        let status = call!(&client, "intercept.status", json!({}));
        let queue = call!(&client, "intercept.queue.list", json!({}));
        let rules = showing.then(|| call!(&client, "intercept.rules.list", json!({})));
        let websocket = websocket
            .then(|| call!(&client, "intercept.ws.queue.list", json!({})))
            .and_then(Result::ok);
        lock(&inbox).push(Arrival::Polled {
            status,
            queue,
            rules,
            websocket,
        });
        Msg::Action(REFRESH)
    })
}

/// [`POLL`]: reads the switch, the queue and the rules again.
pub fn poll(app: &mut App) -> Cmd<Msg> {
    start_poll(app)
}

/// The tick: the first one reads the queue (attach), then every
/// [`POLL_EVERY`].
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    let due = {
        let mut s = app.intercept.borrow_mut();
        match s.since_poll {
            None => true,
            Some(since) => {
                let since = since.saturating_add(dt);
                s.since_poll = Some(since);
                since >= s.poll_every.unwrap_or(POLL_EVERY) && !s.polling
            }
        }
    };
    if due { start_poll(app) } else { Cmd::None }
}

/// Sets the period of the fallback read (default [`POLL_EVERY`]); a test
/// sets it long to show the notices alone keep the view current.
pub fn set_poll_every(app: &App, every: Duration) {
    app.intercept.borrow_mut().poll_every = Some(every);
}

/// A Dirty: when an intercept notice came (bn-s1oc) or the stored flows in
/// state `intercepted` changed, a flow was paused or let go, so the queue is
/// read again.
pub(crate) fn on_dirty(app: &App) -> Cmd<Msg> {
    let notices = app.bridge.stats().intercept_notices;
    // A flow's newer row follows its older one in the store: the last says.
    let now: BTreeSet<u64> = app.bridge.with_store(|store| {
        let mut latest = BTreeMap::new();
        for row in store.rows() {
            latest.insert(row.id, row.state == "intercepted");
        }
        latest
            .into_iter()
            .filter_map(|(id, held)| held.then_some(id))
            .collect()
    });
    let changed = {
        let mut s = app.intercept.borrow_mut();
        let changed = now != s.intercepted || notices != s.notices;
        s.intercepted = now;
        s.notices = notices;
        changed
    };
    if changed { start_poll(app) } else { Cmd::None }
}

/// One line about a paused flow, for toasts and rows (captured bytes: the
/// caller escapes).
fn describe(row: &PausedRow) -> String {
    let mut out = format!("#{} ", row.id);
    match Direction::of(row) {
        Direction::Request => {
            let _ = write!(
                out,
                "{} {}",
                row.method.as_deref().unwrap_or("?"),
                row.target.as_deref().unwrap_or(&row.destination)
            );
        }
        Direction::Response => {
            let _ = write!(
                out,
                "response {} to {} {}",
                row.status.map_or_else(|| "?".to_owned(), |s| s.to_string()),
                row.method.as_deref().unwrap_or("?"),
                row.target.as_deref().unwrap_or(&row.destination)
            );
        }
    }
    out
}

fn polled(
    app: &mut App,
    status: Result<InterceptStatus, CommandError>,
    queue: Result<Vec<PausedRow>, CommandError>,
    rules: Option<Result<Vec<InterceptRuleRow>, CommandError>>,
    websocket: Option<Vec<PausedWsRow>>,
) {
    let mut toasts = Vec::new();
    let mut clear_notices = false;
    let mut paused_flows: Option<BTreeSet<u64>> = None;
    let header = {
        let mut s = app.intercept.borrow_mut();
        s.polling = false;
        match status {
            Ok(status) => s.status = Some(status),
            Err(e) => tracing::debug!("intercept.status: {}", e.message()),
        }
        if let Some(Ok(rules)) = rules {
            s.rules = rules;
            s.rule_cursor = s.rule_cursor.min(s.rules.len().saturating_sub(1));
        }
        if let Some(rows) = websocket {
            let selected = s.websocket_queue.get(s.websocket_cursor).map(|row| row.id);
            s.websocket_cursor = selected
                .and_then(|id| rows.iter().position(|row| row.id == id))
                .unwrap_or_else(|| s.websocket_cursor.min(rows.len().saturating_sub(1)));
            s.websocket_queue = rows;
        }
        match queue {
            Ok(queue) => {
                let held = s.queue.get(s.cursor).map(|r| r.id);
                let ids: BTreeSet<u64> = queue.iter().map(|r| r.id).collect();
                clear_notices = s.known.as_ref().is_some_and(|known| !known.is_subset(&ids));
                let fresh: Vec<&PausedRow> = queue
                    .iter()
                    .filter(|r| s.known.as_ref().is_some_and(|k| !k.contains(&r.id)))
                    .collect();
                if s.known.is_none() && !queue.is_empty() {
                    toasts.push(format!("{} flow(s) paused: i opens the queue", queue.len()));
                } else if fresh.len() > TOAST_EACH {
                    toasts.push(format!("{} flows paused: i opens the queue", fresh.len()));
                } else {
                    for row in fresh {
                        toasts.push(format!("Paused {}: i opens the queue", describe(row)));
                    }
                }
                s.cursor = held
                    .and_then(|id| queue.iter().position(|r| r.id == id))
                    .unwrap_or_else(|| s.cursor.min(queue.len().saturating_sub(1)));
                if let Some(editor) = &mut s.editor
                    && !ids.contains(&editor.hold)
                    && !editor.sending
                {
                    editor.banner = vec![(
                        Role::Warning,
                        format!(
                            "Paused flow {} is no longer in the queue (another client or the timeout let it go); Esc closes",
                            editor.hold
                        ),
                    )];
                }
                s.known = Some(ids);
                paused_flows = Some(queue.iter().filter_map(|r| r.flow).collect());
                s.queue = queue;
            }
            Err(e) => tracing::debug!("intercept.queue.list: {}", e.message()),
        }
        s.status.as_ref().map(|status| Intercept {
            on: status.enabled,
            active_rules: status.active_rules,
            paused: s.queue.len(),
        })
    };
    if header.is_some() {
        app.set_intercept(header);
    }
    // bn-s1oc: the table's paused rows agree with the queue as read.
    if let Some(paused) = paused_flows {
        app.bridge.feed().settle_paused(&paused);
    }
    app.pause_notices(clear_notices, &toasts);
}

// ---- the queue overlay ---------------------------------------------------------

/// The keys bound in `context`, and their footer entries.
pub(super) fn context_keys(
    app: &App,
    context: &str,
) -> (Keys<ActionId>, Vec<(String, &'static str)>) {
    let mut keys = Keys::new();
    let mut footer = Vec::new();
    for binding in app.keymap().keys().bindings() {
        if binding.context.as_deref() != Some(context) {
            continue;
        }
        let Ok(chord) = Chord::parse(&binding.chord) else {
            continue;
        };
        keys.bind(
            &chord,
            None,
            binding.action,
            binding.label.as_deref().unwrap_or(""),
        );
        let hint = app.keymap().find(binding.action).map_or("", |d| d.hint);
        footer.push((binding.chord, hint));
    }
    (keys, footer)
}

/// The queue overlay: the switch, the paused flows and the rules.
#[derive(Debug)]
pub struct QueueOverlay {
    handle: InterceptHandle,
    keys: Keys<ActionId>,
    footer: Vec<(String, &'static str)>,
}

impl Modal<Msg> for QueueOverlay {
    fn name(&self) -> &'static str {
        actions::INTERCEPT
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        if self.handle.borrow().rule_field.is_some() {
            return self.field_event(event);
        }
        let Event::Key(key) = event else {
            return Handled::Consumed;
        };
        if key.code == KeyCode::Esc {
            self.handle.borrow_mut().showing = false;
            return Handled::Close;
        }
        if let Some(id) = self.keys.lookup("", *key) {
            return Handled::Emit(Msg::Action(id));
        }
        let mut s = self.handle.borrow_mut();
        let (len, at) = match s.pane {
            Pane::Queue => (s.queue.len(), s.cursor),
            Pane::Rules => (s.rules.len(), s.rule_cursor),
            Pane::WebSocket => (s.websocket_queue.len(), s.websocket_cursor),
        };
        let to = match key.code {
            KeyCode::Up | KeyCode::Char('k') => at.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => (at + 1).min(len.saturating_sub(1)),
            KeyCode::Home => 0,
            KeyCode::End => len.saturating_sub(1),
            _ => at,
        };
        match s.pane {
            Pane::Queue => s.cursor = to,
            Pane::Rules => s.rule_cursor = to,
            Pane::WebSocket => s.websocket_cursor = to,
        }
        Handled::Consumed
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let s = self.handle.borrow();
        let area = screen.inset(1);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Intercept", Style::new());
        let body = Rect::new(
            inner.x.saturating_add(1),
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        if body.height < 4 {
            return;
        }
        // bn-18jx: the open rule field takes the three rows over the footer.
        let field_rows: u16 = if s.rule_field.is_some() && body.height >= 7 {
            3
        } else {
            0
        };
        let usable = usize::from(body.height - 1 - field_rows);
        let mut lines: Vec<Line<'static>> = Vec::new();
        lines.push(Line::from_spans(status_spans(s.status.as_ref())));
        if let Some((role, text)) = &s.banner {
            lines.push(Line::from_spans(escaped(text, *role)));
        }
        lines.push(Line::from_spans([]));
        if s.pane == Pane::WebSocket {
            lines.extend(websocket_lines(&s, usable.saturating_sub(lines.len())));
        } else {
            let rules = rule_lines(&s);
            // The paused flows get what the rules leave, scrolled to the cursor.
            let room = usable.saturating_sub(lines.len() + 2 + rules.len()).max(1);
            lines.extend(queue_lines(&s, room));
            lines.push(Line::from_spans([]));
            lines.extend(rules);
        }
        for (i, line) in lines.iter().take(usable).enumerate() {
            let Ok(y) = u16::try_from(i) else { break };
            surface.line(body.row(y), line);
        }
        let footer_y = body.bottom().saturating_sub(1);
        let footer_area = Rect::new(body.x, footer_y, body.width, 1);
        match s.rule_field.as_ref() {
            Some(field) => {
                if field_rows > 0 {
                    let area = Rect::new(body.x, footer_y - field_rows, body.width, field_rows);
                    draw_rule_field(surface, area, field);
                }
                draw_field_footer(surface, footer_area, field);
            }
            None => draw_footer(surface, footer_area, &self.footer, None),
        }
    }
}

impl QueueOverlay {
    /// An event while the rule field is open: it owns every key.
    fn field_event(&self, event: &Event) -> Handled<Msg> {
        let mut s = self.handle.borrow_mut();
        let Some(field) = s.rule_field.as_mut() else {
            return Handled::Consumed;
        };
        match event {
            // While the add is on its way, Escape waits for its outcome.
            Event::Key(key) if key.code == KeyCode::Esc && !field.sending => {
                s.rule_field = None;
                s.banner = Some((Role::Muted, "No rule added".to_owned()));
                Handled::Consumed
            }
            Event::Key(key) if key.code == KeyCode::Enter => {
                if field.sending || field.problem.is_some() {
                    return Handled::Consumed;
                }
                Handled::Emit(Msg::Action(RULE_SUBMIT))
            }
            Event::Key(key) if key.code == KeyCode::Tab => {
                if field.input.value().is_empty()
                    && !field.sending
                    && let Some(suggestion) = field.suggestion.clone()
                {
                    field.input.set_value(&suggestion);
                    field.check();
                }
                Handled::Consumed
            }
            _ => {
                if !field.sending && field.input.handle(event) {
                    field.check();
                }
                Handled::Consumed
            }
        }
    }
}

/// The rule field: the input, then what is wrong with it under the token
/// (or what Enter does), then the hint.
fn draw_rule_field(surface: &mut Surface<'_, '_>, area: Rect, field: &RuleField) {
    const LABEL: &str = "New rule: ";
    let label_w = u16::try_from(display_cols(LABEL)).unwrap_or(0);
    // Drawn within `area`: `Surface::print` would run over the border.
    let put = |surface: &mut Surface<'_, '_>, x: u16, y: u16, text: &str, role: Role| {
        let width = area.right().saturating_sub(x);
        surface.line(
            Rect::new(x, y, width, 1),
            &Line::from_spans([Span::role(text.to_owned(), role)]),
        );
    };
    put(surface, area.x, area.y, LABEL, Role::Accent);
    let input = Rect::new(
        area.x + label_w,
        area.y,
        area.width.saturating_sub(label_w),
        1,
    );
    field.input.draw(surface, input);
    let status = area.row(1);
    let hint = area.row(2);
    if let Some(why) = &field.refused {
        surface.line(status, &Line::from_spans(escaped(why, Role::Error)));
    } else {
        match &field.problem {
            Some(RuleProblem::Parse(error)) => {
                let text = field.input.value();
                let start = error.span.start.min(text.len());
                let carets = TextInput::width_of(error.span.slice(text)).max(1);
                let column = field.input.column_of(input, start).unwrap_or(input.x);
                let message = format!("{} Not added: {}", "^".repeat(carets), error.kind);
                put(surface, column, status.y, &message, Role::Error);
                if let Some(help) = error.kind.help() {
                    surface.line(
                        hint,
                        &Line::from_spans(escaped(&format!("help: {help}"), Role::Muted)),
                    );
                    return;
                }
            }
            Some(RuleProblem::Empty) => surface.line(
                status,
                &Line::from_spans([Span::role(
                    "Type a filter; - pauses all in-scope traffic.",
                    Role::Muted,
                )]),
            ),
            None if field.sending => surface.line(
                status,
                &Line::from_spans([Span::role("Adding the rule…", Role::Muted)]),
            ),
            None => surface.line(
                status,
                &Line::from_spans([Span::role("Valid: Enter adds this rule.", Role::Success)]),
            ),
        }
    }
    if let Some(suggestion) = field
        .suggestion
        .as_ref()
        .filter(|_| field.input.value().is_empty())
    {
        surface.line(
            hint,
            &Line::from_spans(escaped(&format!("Tab fills in: {suggestion}"), Role::Muted)),
        );
    }
}

/// The footer while the rule field is open: its own keys only.
fn draw_field_footer(surface: &mut Surface<'_, '_>, area: Rect, field: &RuleField) {
    let mut keys = vec![("Enter", "add rule")];
    if field.suggestion.is_some() && field.input.value().is_empty() {
        keys.push(("Tab", "fill in"));
    }
    keys.push(("Esc", "cancel"));
    let mut spans = Vec::new();
    for (chord, hint) in keys {
        spans.push(Span::role(chord, Role::Accent));
        spans.push(Span::role(format!(" {hint}  "), Role::Muted));
    }
    surface.line(area, &Line::from_spans(spans));
}

fn websocket_lines(s: &State, room: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from_spans([Span::role(
        format!("Paused WebSocket messages ({})", s.websocket_queue.len()),
        Role::Accent,
    )])];
    if s.websocket_queue.is_empty() {
        lines.push(Line::from_spans([Span::role(
            "  No paused WebSocket messages",
            Role::Muted,
        )]));
        return lines;
    }
    let rows = room.saturating_sub(1);
    let first = (s.websocket_cursor + 1).saturating_sub(rows);
    for (index, row) in s.websocket_queue.iter().enumerate().skip(first).take(rows) {
        let selected = index == s.websocket_cursor;
        let flow = row
            .flow
            .map_or_else(|| "not captured".to_owned(), |id| format!("flow #{id}"));
        let text = format!(
            "{}#{} {} {} B {} · {flow} · rule {}",
            if selected { "> " } else { "  " },
            row.id,
            row.opcode,
            row.bytes,
            row.direction,
            row.rule
        );
        lines.push(Line::from_spans(escaped(
            &text,
            if selected { Role::Accent } else { Role::Text },
        )));
    }
    lines
}

fn pane_role(s: &State, pane: Pane) -> Role {
    if s.pane == pane {
        Role::Accent
    } else {
        Role::Header
    }
}

/// The paused flows' title and at most `room - 1` rows, scrolled so the
/// cursor shows.
fn queue_lines(s: &State, room: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from_spans([Span::role(
        format!("Paused ({})", s.queue.len()),
        pane_role(s, Pane::Queue),
    )])];
    if s.queue.is_empty() {
        lines.push(Line::from_spans([Span::role(
            "  Nothing is paused. Flows the rules match wait here.",
            Role::Muted,
        )]));
        return lines;
    }
    let rows = room.saturating_sub(1).max(1);
    let first = (s.cursor + 1).saturating_sub(rows);
    for (i, row) in s.queue.iter().enumerate().skip(first).take(rows) {
        let on = i == s.cursor && s.pane == Pane::Queue;
        let mut text = format!("{}{}", if on { "> " } else { "  " }, describe(row));
        let _ = write!(
            text,
            "  {}  waited {}s  rule {}",
            row.flow
                .map_or_else(|| "not captured".to_owned(), |f| format!("flow {f}")),
            row.waited_secs,
            row.rule
        );
        let role = if on { Role::Accent } else { Role::Text };
        lines.push(Line::from_spans(escaped(&text, role)));
    }
    lines
}

/// The rules' title and rows.
fn rule_lines(s: &State) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from_spans([Span::role(
        format!("Rules ({})", s.rules.len()),
        pane_role(s, Pane::Rules),
    )])];
    if s.rules.is_empty() {
        lines.push(Line::from_spans([Span::role(
            "  No rule: a adds one from the filter or the selected flow; A types one.",
            Role::Muted,
        )]));
    }
    for (i, rule) in s.rules.iter().enumerate() {
        let on = i == s.rule_cursor && s.pane == Pane::Rules;
        let direction = match rule.direction {
            InterceptDirection::Request => "request",
            InterceptDirection::Response => "response",
            InterceptDirection::Both => "both",
        };
        let text = format!(
            "{}{} {}  {}  {direction}{}",
            if on { "> " } else { "  " },
            rule.n,
            rule.name,
            rule.filter,
            if rule.enabled { "" } else { "  (off)" }
        );
        let role = if on { Role::Accent } else { Role::Text };
        lines.push(Line::from_spans(escaped(&text, role)));
    }
    lines
}

fn status_spans(status: Option<&InterceptStatus>) -> Vec<Span<'static>> {
    let Some(status) = status else {
        return vec![Span::role("Reading the intercept state…", Role::Muted)];
    };
    // bn-1xbo: on with no active rule pauses nothing: say it is idle.
    let idle = status.enabled && status.active_rules == 0;
    let (word, role) = match (status.enabled, idle) {
        (true, true) => ("Intercept on, idle", Role::Muted),
        (true, false) => ("Intercept on", Role::Success),
        (false, _) => ("Intercept off", Role::Warning),
    };
    let timeout = status.timeout_secs.map_or_else(
        || "paused flows wait for a decision".to_owned(),
        |t| format!("a paused flow waits {t}s, then {}", status.on_timeout),
    );
    let rules = if idle {
        format!(
            " · {} rule(s), none active: nothing pauses · {timeout}",
            status.rules
        )
    } else {
        format!(
            " · {} rule(s), {} active · {timeout}",
            status.rules, status.active_rules
        )
    };
    vec![Span::role(word, role), Span::role(rules, Role::Muted)]
}

/// The footer: each key and its word; `send` is the editor's forward,
/// described by its cost.
fn draw_footer(
    surface: &mut Surface<'_, '_>,
    area: Rect,
    footer: &[(String, &'static str)],
    send: Option<&str>,
) {
    let mut spans = Vec::new();
    for (chord, hint) in footer {
        let hint = match (send, *hint) {
            (Some(text), "forward") => text.to_owned(),
            _ => (*hint).to_owned(),
        };
        spans.push(Span::role(chord.clone(), Role::Accent));
        spans.push(Span::role(format!(" {hint}  "), Role::Muted));
    }
    spans.push(Span::role("Esc", Role::Accent));
    spans.push(Span::role(" close", Role::Muted));
    surface.line(area, &Line::from_spans(spans));
}

// ---- the editor overlay ----------------------------------------------------------

/// The intercept editor overlay. See the module docs.
#[derive(Debug)]
pub struct HeldEditor {
    handle: InterceptHandle,
}

impl Modal<Msg> for HeldEditor {
    fn name(&self) -> &'static str {
        EDIT
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let mut s = self.handle.borrow_mut();
        let Some(editor) = s.editor.as_mut() else {
            return Handled::Close;
        };
        // An event here means the scope dialog is closed: an edit it asked
        // about and did not confirm stays unsent, and the flow paused.
        editor.pending = None;
        if let Event::Key(key) = event {
            if key.code == KeyCode::Esc {
                s.editor = None;
                return Handled::Close;
            }
            if let Some(id) = editor.keys.lookup("", *key) {
                return Handled::Emit(Msg::Action(id));
            }
        }
        if editor.original.is_none() {
            return Handled::Consumed;
        }
        // bn-dok4: a click puts the cursor, the wheel scrolls; neither edits,
        // so both work while a forward is on its way.
        if let Event::Mouse(mouse) = event {
            editor.text.on_mouse(mouse);
            return Handled::Consumed;
        }
        if editor.sending {
            return Handled::Consumed;
        }
        if matches!(event, Event::Key(_) | Event::Paste(_)) && editor.text.handle(event) {
            editor.recost();
        }
        Handled::Consumed
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let s = self.handle.borrow();
        let Some(e) = s.editor.as_ref() else { return };
        let area = screen.inset(1);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let flow = e
            .flow
            .map_or_else(|| "not captured".to_owned(), |f| format!("flow #{f}"));
        let title = format!(
            "Paused {} #{} · {flow} · {}",
            e.direction.word(),
            e.hold,
            e.target
        );
        let title: String = escaped(&title, Role::Header)
            .iter()
            .map(|span| span.text.to_string())
            .collect();
        let inner = surface.panel(area, &title, Style::new());
        let body = Rect::new(
            inner.x.saturating_add(1),
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        if body.height < 4 {
            return;
        }
        let footer_y = body.bottom().saturating_sub(1);
        draw_footer(
            surface,
            Rect::new(body.x, footer_y, body.width, 1),
            &e.footer,
            Some(&send_hint(e)),
        );
        if let Some(why) = &e.failure {
            surface.line(
                body.row(0),
                &Line::from_spans(escaped(&format!("Cannot edit: {why}"), Role::Error)),
            );
            return;
        }
        if e.original.is_none() {
            surface.line(
                body.row(0),
                &Line::from_spans([Span::role("Reading the paused message…", Role::Muted)]),
            );
            return;
        }
        let mut notes = vec![badge(e)];
        notes.extend(e.banner.iter().cloned());
        let banner = BannerLayout::new(
            &notes[..notes.len().min(5)],
            body.width,
            body.height.saturating_sub(3),
        );
        let editor_rows = body.height - banner.height - 2;
        e.text.draw(
            surface,
            Rect::new(body.x, body.y, body.width, editor_rows),
            true,
        );
        let rule_y = body.y + editor_rows;
        let hint = if e.direction == Direction::Request {
            "── destination: use absolute URL "
        } else {
            ""
        };
        let rule = format!(
            "{hint}{}",
            "─".repeat(usize::from(body.width).saturating_sub(display_cols(hint)))
        );
        surface.line(
            Rect::new(body.x, rule_y, body.width, 1),
            &Line::from_spans([Span::role(rule, Role::Border)]),
        );
        banner.draw(
            surface,
            Rect::new(body.x, rule_y + 1, body.width, banner.height),
        );
    }
}

/// The footer word of `Ctrl+S`, with the unit an edit of the destination
/// takes; a content edit shows no cost.
fn send_hint(e: &Editor) -> String {
    match e.cost {
        Cost::Unchanged => "forward unchanged".to_owned(),
        Cost::Content => "forward edited".to_owned(),
        Cost::Destination => format!("forward edited ({UNITS_PER_REDIRECT} unit)"),
    }
}

/// The line that says what forwarding does to the flow.
fn badge(e: &Editor) -> (Role, String) {
    match (e.direction, e.cost) {
        (_, Cost::Unchanged) => (
            Role::Muted,
            "Unchanged: forwarded as paused, the flow stays relayed.".to_owned(),
        ),
        (Direction::Response, _) => (
            Role::Warning,
            "Edited response: the client gets exactly this text (Content-Length corrected)."
                .to_owned(),
        ),
        (Direction::Request, Cost::Content) => (
            Role::Warning,
            "Becomes originated: the scope and the pass check it.".to_owned(),
        ),
        (Direction::Request, Cost::Destination) => (
            Role::Warning,
            format!(
                "Becomes originated, to a new destination: the scope and the pass check it, \
                 and it takes {UNITS_PER_REDIRECT} unit of the pass's requests ceiling."
            ),
        ),
    }
}

// ---- actions -------------------------------------------------------------------

/// `i`: opens the queue overlay and reads the queue again.
pub fn open(app: &mut App) -> Cmd<Msg> {
    if app.client.is_none() {
        app.toast(
            Level::Error,
            "No engine is connected, so nothing is paused: teapot proxy start",
        );
        return Cmd::None;
    }
    let (keys, footer) = context_keys(app, actions::INTERCEPT);
    app.intercept.borrow_mut().showing = true;
    app.open(QueueOverlay {
        handle: app.intercept.clone(),
        keys,
        footer,
    });
    start_poll(app)
}

/// Runs `work` on a worker and leaves its result as [`Arrival::Did`].
fn decide(
    app: &App,
    what: String,
    offer_rule: bool,
    work: impl FnOnce(&SharedClient) -> Result<Value, CommandError> + Send + 'static,
) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let inbox = Arc::clone(&app.intercept.borrow().inbox);
    Cmd::task(move || {
        let result = work(&client);
        lock(&inbox).push(Arrival::Did {
            what,
            result,
            offer_rule,
        });
        Msg::Action(REFRESH)
    })
}

fn selected_websocket(app: &App) -> Option<PausedWsRow> {
    let s = app.intercept.borrow();
    s.websocket_queue.get(s.websocket_cursor).cloned()
}

fn decide_websocket(app: &App, command: &'static str, decision: &str) -> Cmd<Msg> {
    if app.overlays().top() != Some(actions::INTERCEPT) {
        return Cmd::None;
    }
    let Some(row) = selected_websocket(app) else {
        return Cmd::None;
    };
    let id = row.id;
    decide(
        app,
        format!("{decision} WebSocket message #{id}"),
        false,
        move |client| call_value(client, command, json!({"id": id})),
    )
}

/// Toggle between HTTP and WebSocket paused messages in the intercept queue.
pub fn switch_websocket(app: &mut App) -> Cmd<Msg> {
    if app.overlays().top() != Some(actions::INTERCEPT) {
        return Cmd::None;
    }
    {
        let mut state = app.intercept.borrow_mut();
        state.pane = if state.pane == Pane::WebSocket {
            Pane::Queue
        } else {
            Pane::WebSocket
        };
    }
    start_poll(app)
}

/// The paused row under the queue cursor.
fn selected(app: &App) -> Option<PausedRow> {
    let s = app.intercept.borrow();
    s.queue.get(s.cursor).cloned()
}

/// `f`: forwards the paused flow under the cursor unchanged.
pub fn forward(app: &mut App) -> Cmd<Msg> {
    if app.intercept.borrow().pane == Pane::WebSocket {
        return decide_websocket(app, "intercept.ws.forward", "Forwarded");
    }
    let Some(row) = selected(app) else {
        return Cmd::None;
    };
    let id = row.id;
    decide(app, format!("Forwarded #{id} unchanged"), false, move |c| {
        call!(c, "intercept.queue.resume", json!({ "id": id }))
    })
}

/// `d`: drops the paused flow under the cursor; in the rules list, asks to
/// remove the rule under the cursor.
pub fn drop_held(app: &mut App) -> Cmd<Msg> {
    let pane = app.intercept.borrow().pane;
    if pane == Pane::WebSocket {
        return decide_websocket(app, "intercept.ws.drop", "Dropped");
    }
    if pane == Pane::Rules {
        let rule = {
            let s = app.intercept.borrow();
            s.rules.get(s.rule_cursor).cloned()
        };
        if let Some(rule) = rule {
            app.intercept.borrow_mut().remove_rule = Some(rule.n);
            app.confirm(
                Confirm::new(
                    "Remove intercept rule",
                    format!("Remove rule {} ({}: {})?", rule.n, rule.name, rule.filter),
                    Msg::Action(RULE_REMOVE_CONFIRMED),
                )
                .labels("Remove", "Keep"),
            );
        }
        return Cmd::None;
    }
    let Some(row) = selected(app) else {
        return Cmd::None;
    };
    let id = row.id;
    decide(app, format!("Dropped #{id}"), false, move |c| {
        call!(c, "intercept.queue.drop", json!({ "id": id }))
    })
}

/// `F`: asks, then forwards every paused flow unchanged.
pub fn forward_all(app: &mut App) -> Cmd<Msg> {
    if app.intercept.borrow().pane == Pane::WebSocket {
        return Cmd::None;
    }
    let ids: Vec<u64> = app.intercept.borrow().queue.iter().map(|r| r.id).collect();
    if ids.is_empty() {
        return Cmd::None;
    }
    let question = format!("Forward all {} paused flows unchanged?", ids.len());
    app.intercept.borrow_mut().forward_all = Some(ids);
    app.confirm(
        Confirm::new("Forward all", question, Msg::Action(FORWARD_ALL_CONFIRMED))
            .labels("Forward all", "Cancel"),
    );
    Cmd::None
}

/// [`FORWARD_ALL_CONFIRMED`]: forwards the flows the dialog was asked about.
pub fn forward_all_confirmed(app: &mut App) -> Cmd<Msg> {
    let Some(ids) = app.intercept.borrow_mut().forward_all.take() else {
        return Cmd::None;
    };
    let count = ids.len();
    decide(
        app,
        format!("Forwarded {count} paused flow(s) unchanged"),
        false,
        move |c| {
            let mut first_error = None;
            let mut done = 0_usize;
            for id in ids {
                match call_value(c, "intercept.queue.resume", json!({ "id": id })) {
                    Ok(_) => done += 1,
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
            }
            first_error.map_or_else(
                || Ok(json!({ "forwarded": done })),
                |e| {
                    Err(CommandError::system(
                        "forward-all-incomplete",
                        format!("{done} of {count} forwarded; #{}", e.message()),
                    ))
                },
            )
        },
    )
}

/// `i` in the queue: turns intercepting on or off.
pub fn toggle(app: &mut App) -> Cmd<Msg> {
    let on = app
        .intercept
        .borrow()
        .status
        .as_ref()
        .is_some_and(|s| s.enabled);
    let (command, what) = if on {
        ("intercept.off", "Intercepting is off")
    } else {
        ("intercept.on", "Intercepting is on")
    };
    decide(app, what.to_owned(), !on, move |c| {
        call!(c, command, json!({}))
    })
}

/// The rule `a` offers: the filter in force, else the selected flow's host
/// and path.
fn offer(app: &App) -> Option<String> {
    let typed = app
        .filter
        .applied()
        .map_or_else(|| app.filter.text(), |applied| applied.text);
    let typed = typed.trim();
    if !typed.is_empty() && teapot_core::filter::parse(typed).is_ok() {
        return Some(typed.to_owned());
    }
    let row = app.selected_row()?;
    rule_from(row.host.as_deref()?, row.path.as_deref())
}

fn offer_rule(app: &mut App) -> bool {
    let Some(filter) = offer(app) else {
        return false;
    };
    let question = format!("Pause requests that match `{filter}`?");
    app.intercept.borrow_mut().offered_rule = Some(filter);
    app.confirm(
        Confirm::new("Intercept rule", question, Msg::Action(RULE_CONFIRMED))
            .labels("Add rule", "Cancel")
            .yes_by_default(),
    );
    true
}

/// `a`: offers a rule from the filter in force or the selected flow.
pub fn add_rule(app: &mut App) -> Cmd<Msg> {
    if !offer_rule(app) {
        return custom_rule(app);
    }
    Cmd::None
}

/// `A`: opens the rule field in the queue overlay (bn-18jx). Tab there puts
/// in the rule `a` would offer.
pub fn custom_rule(app: &mut App) -> Cmd<Msg> {
    if app.overlays().top() != Some(actions::INTERCEPT) {
        return Cmd::None;
    }
    let suggestion = offer(app);
    let mut s = app.intercept.borrow_mut();
    if s.rule_field.is_none() {
        s.rule_field = Some(RuleField::new(suggestion));
    }
    Cmd::None
}

/// [`RULE_SUBMIT`]: Enter in the rule field. Adds the typed rule once, when
/// the parser takes it; the outcome shows in the queue overlay.
pub fn submit_rule(app: &mut App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let mut s = app.intercept.borrow_mut();
    let inbox = Arc::clone(&s.inbox);
    let Some(field) = s.rule_field.as_mut() else {
        return Cmd::None;
    };
    if field.sending {
        return Cmd::None;
    }
    let filter = match check_rule(field.input.value()) {
        Ok(filter) => filter,
        Err(problem) => {
            field.problem = Some(problem);
            return Cmd::None;
        }
    };
    field.sending = true;
    Cmd::task(move || {
        let result = call_value(
            &client,
            "intercept.rules.add",
            json!({ "filter": filter.clone() }),
        );
        lock(&inbox).push(Arrival::RuleAdded { filter, result });
        Msg::Action(REFRESH)
    })
}

/// The queue overlay's line for an added rule: its number and name, or that
/// it was there already.
fn rule_added_line(filter: &str, value: &Value) -> String {
    let change = value.as_array().and_then(|rows| rows.first());
    let field = |key: &str| change.and_then(|c| c.get(key));
    let n = field("n").and_then(Value::as_u64);
    let name = field("name").and_then(Value::as_str).unwrap_or("");
    match (field("change").and_then(Value::as_str), n) {
        (Some("added"), Some(n)) => {
            format!("Added rule {n} ({name}); flows that match {filter} pause")
        }
        (Some(change), Some(n)) if change != "added" => {
            format!("Rule {n} ({name}) already pauses {filter}: nothing changed")
        }
        _ => format!("Added a rule: {filter}"),
    }
}

/// [`RULE_CONFIRMED`]: adds the rule the dialog was asked about.
pub fn rule_confirmed(app: &mut App) -> Cmd<Msg> {
    let Some(filter) = app.intercept.borrow_mut().offered_rule.take() else {
        return Cmd::None;
    };
    decide(app, format!("Added a rule: {filter}"), false, move |c| {
        call!(c, "intercept.rules.add", json!({ "filter": filter }))
    })
}

/// [`RULE_REMOVE_CONFIRMED`]: removes the rule the dialog was asked about.
pub fn rule_remove_confirmed(app: &mut App) -> Cmd<Msg> {
    let Some(n) = app.intercept.borrow_mut().remove_rule.take() else {
        return Cmd::None;
    };
    decide(app, format!("Removed rule {n}"), false, move |c| {
        call!(
            c,
            "intercept.rules.remove",
            json!({ "rule": n.to_string() })
        )
    })
}

/// `Tab`: moves the keys between the paused flows and the rules.
pub fn switch_pane(app: &mut App) -> Cmd<Msg> {
    let mut s = app.intercept.borrow_mut();
    s.pane = match s.pane {
        Pane::Queue => Pane::Rules,
        Pane::Rules | Pane::WebSocket => Pane::Queue,
    };
    Cmd::None
}

/// `?`: the queue's keys and the matching CLI commands.
pub fn open_help(app: &mut App) -> Cmd<Msg> {
    help::open_for(app, &[actions::INTERCEPT])
}

/// `F1` in the editor: its keys and the matching CLI commands.
pub fn open_edit_help(app: &mut App) -> Cmd<Msg> {
    help::open_for(app, &[EDIT])
}

/// `Enter`: opens the editor on the paused message under the cursor and
/// reads it (`intercept.queue.show`, on a worker).
pub fn edit(app: &mut App) -> Cmd<Msg> {
    if app.intercept.borrow().pane == Pane::WebSocket
        && app.overlays().top() == Some(actions::INTERCEPT)
    {
        let row = selected_websocket(app);
        return row.map_or(Cmd::None, |row| {
            super::websocket_intercept::open_paused(app, row)
        });
    }
    let Some(row) = selected(app) else {
        return Cmd::None;
    };
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let (keys, footer) = context_keys(app, EDIT);
    let hold = row.id;
    let inbox = {
        let mut s = app.intercept.borrow_mut();
        s.generations += 1;
        let generation = s.generations;
        s.editor = Some(Editor {
            generation,
            hold,
            flow: row.flow,
            direction: Direction::of(&row),
            target: row.destination.clone(),
            original: None,
            failure: None,
            text: RequestText::default().with_target(TEXT),
            cost: Cost::Unchanged,
            banner: Vec::new(),
            sending: false,
            pending: None,
            keys,
            footer,
        });
        Arc::clone(&s.inbox)
    };
    app.open(HeldEditor {
        handle: app.intercept.clone(),
    });
    Cmd::task(move || {
        let result = call!(&client, "intercept.queue.show", json!({ "id": hold })).map(Box::new);
        lock(&inbox).push(Arrival::Loaded { hold, result });
        Msg::Action(REFRESH)
    })
}

/// `Enter` in the flow table (bn-s1oc): opens the editor on the selected
/// flow when it is paused; otherwise says what Enter does.
pub fn edit_row(app: &mut App) -> Cmd<Msg> {
    let Some(row) = app.selected_row() else {
        return Cmd::None;
    };
    let at = {
        let s = app.intercept.borrow();
        s.queue.iter().position(|r| r.flow == Some(row.id))
    };
    match at {
        Some(at) => {
            app.intercept.borrow_mut().cursor = at;
            edit(app)
        }
        None if row.state == "intercepted" => {
            app.toast(
                Level::Info,
                &format!("Flow {} is no longer paused (the queue let it go)", row.id),
            );
            start_poll(app)
        }
        None => {
            app.toast(
                Level::Info,
                &format!(
                    "Flow {} is not paused: Enter edits a paused flow (i opens the queue)",
                    row.id
                ),
            );
            Cmd::None
        }
    }
}

/// Starts forwarding the editor's text: unchanged is a plain resume; an edit
/// is checked with `dry_run` first and sent only when the check passes.
fn start_send(app: &App, text: Option<String>) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let mut s = app.intercept.borrow_mut();
    let inbox = Arc::clone(&s.inbox);
    let Some(editor) = s.editor.as_mut() else {
        return Cmd::None;
    };
    editor.sending = true;
    editor.pending = None;
    editor.banner = vec![(Role::Muted, "Forwarding…".to_owned())];
    let hold = editor.hold;
    let key = match editor.direction {
        Direction::Request => "request",
        Direction::Response => "response",
    };
    Cmd::task(move || {
        let result = text
            .as_ref()
            .map_or_else(
                || call!(&client, "intercept.queue.resume", json!({ "id": hold })),
                |edited| {
                    call_value(
                        &client,
                        "intercept.queue.resume",
                        json!({ "id": hold, key: edited, "dry_run": true }),
                    )
                    .and_then(|_| {
                        call!(
                            &client,
                            "intercept.queue.resume",
                            json!({ "id": hold, key: edited }),
                        )
                    })
                },
            )
            .map(Box::new);
        lock(&inbox).push(Arrival::Sent { hold, text, result });
        Msg::Action(REFRESH)
    })
}

/// `Ctrl+S` in the editor: forwards the text, unchanged or edited.
pub fn send(app: &mut App) -> Cmd<Msg> {
    let text = {
        let mut s = app.intercept.borrow_mut();
        let Some(editor) = s.editor.as_mut() else {
            return Cmd::None;
        };
        let Some(original) = editor.original.as_ref() else {
            return Cmd::None;
        };
        if editor.sending {
            return Cmd::None;
        }
        let mut text = editor.text.text();
        if editor.direction == Direction::Request
            && let Some(destination) =
                teapot_core::flow::Destination::of_absolute_target(editor.target.as_bytes())
        {
            text = retarget_host(original, &text, &destination);
            editor.text.set_text(&text);
        }
        (text != *original).then_some(text)
    };
    start_send(app, text)
}

/// [`SEND_CONFIRMED`]: the scope dialog added the host; forwards the text it
/// was asked about. Nothing when no edit waits for it.
pub fn send_confirmed(app: &mut App) -> Cmd<Msg> {
    let text = {
        let mut s = app.intercept.borrow_mut();
        match s.editor.as_mut() {
            Some(editor) if !editor.sending => editor.pending.take(),
            _ => None,
        }
    };
    text.map_or(Cmd::None, |text| start_send(app, Some(text)))
}

/// `Ctrl+R` in the editor: puts back the paused message as it was.
pub fn reset(app: &mut App) -> Cmd<Msg> {
    let mut s = app.intercept.borrow_mut();
    if let Some(editor) = s.editor.as_mut()
        && let Some(original) = editor.original.clone()
    {
        editor.text.set_text(&original);
        editor.cost = Cost::Unchanged;
        editor.banner.clear();
    }
    Cmd::None
}

/// The lines a refusal shows: the message, the fix, the next commands.
fn refusal(e: &CommandError, what: &str) -> Vec<(Role, String)> {
    let mut out = vec![(
        Role::Error,
        format!(
            "Not {what} ({}, exit {}); {}",
            e.reason(),
            e.exit().code(),
            e.message()
        ),
    )];
    if let Some(fix) = e.fix() {
        out.push((Role::Warning, format!("{FIX_PREFIX}{fix}")));
    }
    for advice in e.advice() {
        if let Some(command) = &advice.command
            && Some(command.as_str()) != e.fix()
        {
            out.push((Role::Muted, format!("Next: {command}")));
        }
    }
    out
}

/// What an arrival asks of the app once the state is let go.
#[derive(Debug, Default)]
struct Follow {
    poll: bool,
    close_editor: bool,
    offer_scope: Option<String>,
    offer_rule: bool,
    toasts: Vec<(Level, String)>,
}

fn take(s: &mut State, arrival: Arrival, follow: &mut Follow) {
    match arrival {
        Arrival::Polled { .. } => {}
        Arrival::Did {
            what,
            result,
            offer_rule,
        } => {
            follow.poll = true;
            match result {
                Ok(value) => {
                    if offer_rule && value.get("rules").and_then(Value::as_u64) == Some(0) {
                        follow.offer_rule = true;
                    }
                    s.banner = Some((Role::Success, what.clone()));
                    follow.toasts.push((Level::Success, what));
                }
                Err(e) => {
                    let mut text = format!("{}: {}", e.reason(), e.message());
                    if let Some(fix) = e.fix() {
                        let _ = write!(text, " - run: {fix}");
                    }
                    s.banner = Some((Role::Error, text.clone()));
                    follow.toasts.push((Level::Error, text));
                }
            }
        }
        Arrival::RuleAdded { filter, result } => rule_added(s, &filter, result, follow),
        Arrival::Loaded { hold, result } => {
            let Some(editor) = s.editor.as_mut().filter(|e| e.hold == hold) else {
                return;
            };
            match result.map_err(|e| e.message().to_owned()).and_then(|d| {
                editor.target.clone_from(&d.row.destination);
                editor.direction = Direction::of(&d.row);
                held_text(&d)
            }) {
                Ok(text) => {
                    editor.text.set_text(&text);
                    editor.original = Some(text);
                    editor.cost = Cost::Unchanged;
                }
                Err(why) => editor.failure = Some(why),
            }
        }
        Arrival::Sent { hold, text, result } => {
            let Some(editor) = s.editor.as_mut().filter(|e| e.hold == hold) else {
                follow.poll = true;
                return;
            };
            editor.sending = false;
            match result {
                Ok(decision) => {
                    follow.close_editor = true;
                    follow.poll = true;
                    let flow = decision
                        .flow
                        .map_or_else(String::new, |f| format!(" (flow #{f})"));
                    let line = format!("#{hold} {}{flow}", decision.decision);
                    s.banner = Some((Role::Success, line.clone()));
                    follow.toasts.push((Level::Success, line));
                }
                Err(e) => {
                    editor.banner = refusal(&e, "forwarded");
                    if e.reason() == OutOfScope::CODE
                        && let Some(host) = fix_host(e.fix())
                    {
                        // bn-e3up: forwarded again only when the engine
                        // proves nothing was sent; otherwise add-only.
                        editor.pending = text.filter(|_| scope::proves_nothing_sent(&e));
                        editor
                            .banner
                            .push((Role::Muted, format!("#{hold} is still paused.")));
                        follow.offer_scope = Some(host);
                    } else {
                        editor.banner.push((
                            Role::Muted,
                            format!("#{hold} is still paused, unless it left the queue."),
                        ));
                    }
                    follow.poll = true;
                }
            }
        }
    }
}

/// The rule field's add finished: the outcome goes in the banner; a refusal
/// stays in the field, its text kept (bn-18jx).
fn rule_added(
    s: &mut State,
    filter: &str,
    result: Result<Value, CommandError>,
    follow: &mut Follow,
) {
    follow.poll = true;
    match result {
        Ok(value) => {
            let line = rule_added_line(filter, &value);
            s.rule_field = None;
            s.banner = Some((Role::Success, line.clone()));
            follow.toasts.push((Level::Success, line));
        }
        Err(e) => {
            let mut text = format!("Not added ({}); {}", e.reason(), e.message());
            if let Some(fix) = e.fix() {
                let _ = write!(text, " - run: {fix}");
            }
            if let Some(field) = s.rule_field.as_mut() {
                field.sending = false;
                field.refused = Some(text.clone());
            }
            s.banner = Some((Role::Error, text));
        }
    }
}

/// "Add <host> to scope and send?" for the refused text of the open editor
/// (bn-e3up). The yes carries the held id, the opening's number and the text,
/// taken now. When it runs it forwards only if that same hold of that same
/// opening is still the open editor; otherwise it forwards nothing and says
/// so.
fn offer_forward(app: &mut App, host: &str) -> Result<(), teapot_core::scope::EntryError> {
    let refused = {
        let mut s = app.intercept.borrow_mut();
        s.editor
            .as_mut()
            .and_then(|e| e.pending.take().map(|text| (e.hold, e.generation, text)))
    };
    let Some((hold, generation, text)) = refused else {
        return scope::offer_add_only(app, host);
    };
    scope::offer_add_and_send_with(
        app,
        host,
        Box::new(move |app| {
            let same = {
                let s = app.intercept.borrow();
                s.editor
                    .as_ref()
                    .is_some_and(|e| e.hold == hold && e.generation == generation && !e.sending)
            };
            if same {
                start_send(app, Some(text))
            } else {
                app.toast(
                    Level::Info,
                    &format!("#{hold} is no longer held in that editor: nothing was forwarded"),
                );
                Cmd::None
            }
        }),
    )
}

/// [`REFRESH`]: takes in what the workers left (the queue, a decision, the
/// paused message, a forward) and opens what it calls for.
pub fn refresh(app: &mut App) -> Cmd<Msg> {
    let arrivals: Vec<Arrival> = {
        let s = app.intercept.borrow();
        let mut inbox = lock(&s.inbox);
        std::mem::take(&mut *inbox)
    };
    let mut follow = Follow::default();
    let mut again = false;
    for arrival in arrivals {
        if let Arrival::Polled {
            status,
            queue,
            rules,
            websocket,
        } = arrival
        {
            polled(app, status, queue, rules, websocket);
            let mut s = app.intercept.borrow_mut();
            again |= std::mem::take(&mut s.again);
        } else {
            take(&mut app.intercept.borrow_mut(), arrival, &mut follow);
        }
    }
    for (level, text) in &follow.toasts {
        app.toast(*level, text);
    }
    if follow.close_editor {
        app.intercept.borrow_mut().editor = None;
        app.close_overlay(EDIT);
    }
    if let Some(host) = follow.offer_scope
        && let Err(e) = offer_forward(app, &host)
    {
        let mut s = app.intercept.borrow_mut();
        if let Some(editor) = s.editor.as_mut() {
            editor.pending = None;
            editor
                .banner
                .push((Role::Error, format!("{host} cannot be a scope entry: {e}")));
        }
    }
    if follow.offer_rule && !offer_rule(app) {
        app.toast(
            Level::Info,
            "Intercepting is on, but no rule pauses anything: a adds one",
        );
    }
    if follow.poll || again {
        return start_poll(app);
    }
    Cmd::None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detail(direction: &str, value: &Value) -> PausedDetail {
        let mut v = json!({
            "id": 3, "flow": 9, "direction": direction, "rule": "r", "held_at": "2026-11-20T10:00:00Z",
            "waited_secs": 1, "method": "POST", "destination": "http://a.test:80",
            "target": "/x", "status": null,
            "request_head": "POST /x HTTP/1.1\r\nHost: a.test\r\n\r\n", "request_body": "{}",
            "request_body_base64": null, "response_head": null, "response_body": null,
            "response_body_base64": null,
        });
        if let (Some(v), Some(extra)) = (v.as_object_mut(), value.as_object()) {
            for (k, x) in extra {
                v.insert(k.clone(), x.clone());
            }
        }
        teapot_api::registry::from_wire(v).expect("a detail")
    }

    #[test]
    fn the_text_is_the_head_a_blank_line_and_the_body() {
        let d = detail("request", &json!({}));
        assert_eq!(
            held_text(&d).as_deref(),
            Ok("POST /x HTTP/1.1\nHost: a.test\n\n{}")
        );
        let d = detail(
            "response",
            &json!({"response_head": "HTTP/1.1 200 OK\r\nA: b\r\n", "response_body": "hi"}),
        );
        assert_eq!(held_text(&d).as_deref(), Ok("HTTP/1.1 200 OK\nA: b\n\nhi"));
    }

    #[test]
    fn a_body_that_is_not_utf8_is_not_editable() {
        let d = detail(
            "request",
            &json!({"request_body": null, "request_body_base64": "/w=="}),
        );
        assert!(held_text(&d).is_err_and(|e| e.contains("not UTF-8")));
        let d = detail(
            "response",
            &json!({"response_head": "HTTP/1.1 200 OK", "response_body_base64": "/w=="}),
        );
        assert!(held_text(&d).is_err_and(|e| e.contains("response's body is not UTF-8")));
    }

    #[test]
    fn only_an_edit_of_the_destination_costs_a_unit() {
        let destination = teapot_core::flow::Destination::of_absolute_target(b"http://a.test:80/")
            .expect("absolute fixture target");
        let cost =
            |before: &str, after: &str, response| cost(before, after, response, Some(&destination));
        let original = "POST /x HTTP/1.1\nHost: a.test\n\n{\"q\":1}";
        assert_eq!(cost(original, original, false), Cost::Unchanged);
        assert_eq!(
            cost(original, &original.replace("\"q\":1", "\"q\":2"), false),
            Cost::Content
        );
        assert_eq!(
            cost(
                original,
                &original.replace("Host: a.test", "Host: b.test"),
                false
            ),
            Cost::Content
        );
        assert_eq!(
            cost(
                original,
                &original.replace("Host: a.test", "host:  A.TEST"),
                false
            ),
            Cost::Content,
            "the same host, spelled otherwise"
        );
        let absolute = "POST http://a.test:80/x HTTP/1.1\nHost: a.test\n\n";
        assert_eq!(
            cost(
                absolute,
                &absolute.replace("http://a.test:80", "http://b.test:80"),
                false
            ),
            Cost::Destination
        );
        assert_eq!(
            cost(original, &original.replace("/x", "http://a.test/x"), false),
            Cost::Content,
            "an absolute target for the current destination does not move it"
        );
        // A Host line in the body is not the header.
        assert_eq!(
            cost(original, &format!("{original}\nHost: b.test"), false),
            Cost::Content
        );
        assert_eq!(
            cost(
                "HTTP/1.1 200 OK\nHost: a\n\n",
                "HTTP/1.1 200 OK\nHost: b\n\n",
                true
            ),
            Cost::Content,
            "a response edit is never a new destination"
        );
    }

    #[test]
    fn a_rule_is_made_only_from_a_plain_host_and_path() {
        assert_eq!(
            rule_from("shop.example.test", Some("/v1/orders")).as_deref(),
            Some("host:shop.example.test path:/v1/orders")
        );
        assert_eq!(
            rule_from("127.0.0.1", Some("/")).as_deref(),
            Some("host:127.0.0.1")
        );
        assert_eq!(
            rule_from("a.test", Some("/a b")).as_deref(),
            Some("host:a.test")
        );
        assert_eq!(rule_from("a test", None), None);
        assert_eq!(rule_from("a\u{1b}]0;x", None), None);
    }
}
