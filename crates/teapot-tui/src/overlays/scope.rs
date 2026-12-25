//! Scope dialogs: add the selection's origin (exact or with subdomains), the
//! refusal dialog "Add <host> to scope and send?", the scope list and remove.
//!
//! - `S` ([`add_selected`]) opens the add dialog for the selected flow: the
//!   exact origin (`https://app.example.com`) or the host with its
//!   subdomains, each with the `teapot scope add ...` command it runs.
//! - `s` ([`open`]) lists the scope (`scope.list`); `d` removes the entry
//!   under the cursor (`scope.remove`).
//! - [`offer_add_and_send`] is the dialog for a scope refusal: the request
//!   editor (bn-14o) and the intercept editor (bn-317) open it instead of a
//!   banner. Confirming runs `scope add <host>` and then delivers the
//!   message the caller gave; Escape adds nothing and sends nothing.
//!
//! # Nothing is added without the dialog's yes
//!
//! Every change goes through the registry commands `scope.add` and
//! `scope.remove` by the command client, on a worker, so the policy lock, the
//! audit log and the engine's snapshot are the CLI's. A dialog does not run a
//! command itself: on confirm it leaves its pick in the [`ScopeHandle`] the
//! app holds and emits [`APPLY`]; only a dialog fills the pick, so the action
//! does nothing when it is reached any other way (the palette).
//!
//! After a change the app asks `scope.list` again ([`SYNC`]) and gives the
//! reply to an open scope list (rows carry the engine's own in-scope flag).
//!
//! Owner: bn-2to.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use teapot_api::commands::scope::ScopeRow;
use teapot_api::registry::CommandError;
use teapot_core::scope::{EntryError, HostPattern, OutOfScope, ScopeEntry};

use crate::app::actions::{self, CommandDone};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::overlays::request_editor::fix_host;
use crate::render_backend::{
    Cmd, Event, Handled, Key, KeyCode, Line, Modal, MouseButton, MouseKind, Rect, Role, Span,
    Style, Surface, Wrap,
};
use crate::shell::toasts::Level;

/// `text` as drawn: escaped (the shared set), for a host or a path that came
/// from traffic or from what a person typed.
fn shown(text: &str) -> String {
    crate::render_backend::grid::escape(text, 400).0
}

/// The action a confirmed dialog emits: runs the change it left in the
/// [`ScopeHandle`].
pub const APPLY: &str = "scope.apply";
/// The action tag of the `scope.add` call: its reply continues the send.
pub const ADDED: &str = "scope.added";
/// The action tag of the `scope.remove` call.
pub const REMOVED: &str = "scope.removed";
/// The action tag of the `scope.list` call that follows a change.
pub const SYNC: &str = "scope.sync";
/// The action tag of the `scope.list` call that opens the list.
pub const SHOW: &str = "scope.show";

/// The hit target of a choice in the add dialog; the index is the choice.
pub const CHOICE: &str = "scope.choice";
/// The hit target of a row of the scope list; the index is the row.
pub const ENTRY: &str = "scope.entry";
/// The hit target of the add dialog's buttons (bn-dok4): 0 adds the chosen
/// entry, as Enter does; 1 adds nothing, as Escape does.
pub const BUTTON: &str = "scope.button";

/// What a confirmed dialog asks for.
#[derive(Debug)]
enum Pick {
    /// Add `entry`, then run `then` if the add worked.
    Add {
        entry: ScopeEntry,
        then: Option<Cont>,
    },
    /// Remove the entry of this row.
    Remove(ScopeRow),
}

/// What runs when a dialog's add has worked.
pub(crate) enum Cont {
    /// A message for the app (the editors' send).
    Msg(Msg),
    /// The refused action, once more (see [`offer_retry`]).
    Retry(RetryFn),
}

impl std::fmt::Debug for Cont {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Msg(_) => "Cont::Msg",
            Self::Retry(_) => "Cont::Retry",
        })
    }
}

/// What runs the refused action once more.
pub type RetryFn = Box<dyn FnOnce(&mut App) -> Cmd<Msg> + Send>;

#[derive(Debug, Default)]
struct Shared {
    /// The scope as the last `scope.list` showed it.
    rows: Vec<ScopeRow>,
    /// [`SHOW`] waits for its `scope.list`: the list opens with that answer,
    /// however often it is asked for meanwhile (bn-qf6gq).
    opening: bool,
    /// A confirmed change, until [`apply`] takes it.
    picked: Option<Pick>,
    /// The last operation number given to an add.
    last_op: u64,
    /// What each add in flight runs when it works, by its operation number.
    /// The `scope.add` call carries the number back in its reply, so two
    /// dialogs never run each other's continuation (bn-e3up). A dialog that
    /// is cancelled never put anything here.
    conts: std::collections::BTreeMap<u64, Cont>,
}

/// What the app and the scope dialogs share: the scope as last listed and
/// the change a dialog confirmed. Cloning gives another handle to the same
/// state.
#[derive(Debug, Clone, Default)]
pub struct ScopeHandle(Arc<Mutex<Shared>>);

impl ScopeHandle {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The entries as the last `scope.list` showed them.
    #[must_use]
    pub fn rows(&self) -> Vec<ScopeRow> {
        self.lock().rows.clone()
    }

    /// Takes `rows` as the scope (the offer's own `scope.list`, bn-11e7).
    pub(crate) fn set_rows(&self, rows: Vec<ScopeRow>) {
        self.lock().rows = rows;
    }
}

// ---- the add dialog -----------------------------------------------------------

/// One thing the add dialog can do.
#[derive(Debug, Clone)]
struct Choice {
    label: String,
    entry: ScopeEntry,
}

impl Choice {
    fn new(label: &str, entry: ScopeEntry) -> Self {
        Self {
            label: label.to_owned(),
            entry,
        }
    }
}

/// A host as it goes into a target: an IPv6 literal gets its brackets.
fn host_text(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// The choices for a flow's destination: its exact origin, and the host with
/// its subdomains when it is a name that can have them.
fn choices_for(
    host: &str,
    scheme: Option<&str>,
    port: Option<u16>,
) -> Result<Vec<Choice>, EntryError> {
    let host = host_text(host);
    let origin = match (scheme, port) {
        (Some(s @ ("http" | "https")), Some(p)) => {
            let default = if s == "https" { 443 } else { 80 };
            if p == default {
                format!("{s}://{host}")
            } else {
                format!("{s}://{host}:{p}")
            }
        }
        (Some(s @ ("http" | "https")), None) => format!("{s}://{host}"),
        _ => host.clone(),
    };
    let mut choices = vec![Choice::new("Exact origin", ScopeEntry::parse(&origin)?)];
    if let Ok(entry) = ScopeEntry::parse(&host).and_then(ScopeEntry::with_subdomains) {
        choices.push(Choice::new("With subdomains", entry));
    }
    Ok(choices)
}

/// The dialog that asks which entry to add, and adds nothing until Enter.
pub struct AddDialog {
    handle: ScopeHandle,
    title: String,
    prompt: String,
    choices: Vec<Choice>,
    selected: usize,
    then: Option<Cont>,
    /// Offers that cannot be accepted, each with the reason (bn-11e7).
    notes: Vec<String>,
}

impl std::fmt::Debug for AddDialog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddDialog")
            .field("prompt", &self.prompt)
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl AddDialog {
    /// The dialog of the scope offer (bn-11e7): `choices` are what can be
    /// added, `notes` the suggestions the pass cannot cover, each with its
    /// reason and no way to accept it.
    pub(crate) fn offer(
        handle: ScopeHandle,
        choices: Vec<(&str, ScopeEntry)>,
        notes: Vec<String>,
    ) -> Self {
        Self {
            handle,
            title: "Add to scope".to_owned(),
            prompt: if choices.is_empty() {
                "Nothing suggested can be added to scope".to_owned()
            } else {
                "Scope is empty. Add what teapot saw?".to_owned()
            },
            choices: choices
                .into_iter()
                .map(|(label, entry)| Choice::new(label, entry))
                .collect(),
            selected: 0,
            then: None,
            notes,
        }
    }

    /// The commands the dialog offers, in order (for tests).
    #[must_use]
    pub fn commands(&self) -> Vec<String> {
        self.choices.iter().map(|c| c.entry.add_command()).collect()
    }

    const fn pick(&mut self, index: usize) {
        if index < self.choices.len() {
            self.selected = index;
        }
    }

    fn confirm(&mut self) -> Handled<Msg> {
        let Some(choice) = self.choices.get(self.selected) else {
            return Handled::Close;
        };
        self.handle.lock().picked = Some(Pick::Add {
            entry: choice.entry.clone(),
            then: self.then.take(),
        });
        Handled::CloseWith(Msg::Action(APPLY))
    }

    fn on_key(&mut self, key: Key) -> Handled<Msg> {
        let last = self.choices.len().saturating_sub(1);
        match (key.code, key.typed()) {
            (KeyCode::Esc, _) | (_, Some('n' | 'N' | 'q')) => Handled::Close,
            (KeyCode::Enter, _) | (_, Some('y' | 'Y')) => self.confirm(),
            (KeyCode::Down | KeyCode::Tab, _) | (_, Some('j')) => {
                self.selected = (self.selected + 1).min(last);
                Handled::Consumed
            }
            (KeyCode::Up | KeyCode::BackTab, _) | (_, Some('k')) => {
                self.selected = self.selected.saturating_sub(1);
                Handled::Consumed
            }
            (_, Some(c)) if c.is_ascii_digit() => {
                if let Some(n) = c.to_digit(10).and_then(|d| usize::try_from(d).ok()) {
                    self.pick(n.saturating_sub(1));
                }
                Handled::Consumed
            }
            // A key typed into a dialog must not act below.
            _ => Handled::Consumed,
        }
    }
}

impl Modal<Msg> for AddDialog {
    fn name(&self) -> &'static str {
        actions::SCOPE
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) => self.on_key(*key),
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
                Some(hit) if hit.target == CHOICE => {
                    self.pick(hit.index);
                    Handled::Consumed
                }
                Some(hit) if hit.target == BUTTON && hit.index == 0 => self.confirm(),
                Some(hit) if hit.target == BUTTON => Handled::Close,
                _ => Handled::Consumed,
            },
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = 76.min(screen.width.saturating_sub(2)).max(30);
        let rows = u16::try_from(self.choices.len() * 3 + self.notes.len()).unwrap_or(u16::MAX);
        // bn-dok4: one row more than the text for the buttons.
        let height = rows.saturating_add(8).min(screen.height.saturating_sub(2));
        let area = screen.centered(width, height);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, &shown(&self.title), Style::new());
        let body = Rect::new(
            inner.x + 1,
            inner.y + 1,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(2),
        );
        surface.text(
            Rect::new(body.x, body.y, body.width, 1),
            &[Line::raw(shown(&self.prompt))],
            Wrap::Clip,
        );
        let mut y = body.y + 2;
        for (i, choice) in self.choices.iter().enumerate() {
            let on = i == self.selected;
            let role = if on { Role::Selected } else { Role::Text };
            let marker = if on { ">" } else { " " };
            let head = Rect::new(body.x, y, body.width, 1);
            surface.line(
                head,
                &Line::from_spans([
                    Span::role(format!("{marker} {} ", i + 1), role),
                    Span::role(shown(&choice.label), role),
                    Span::role(
                        format!("  {}", shown(&choice.entry.target_text())),
                        Role::Muted,
                    ),
                ]),
            );
            surface.line(
                Rect::new(body.x + 4, y + 1, body.width.saturating_sub(4), 1),
                &Line::from_spans([Span::role(shown(&choice.entry.add_command()), Role::Muted)]),
            );
            surface.record_hit(Rect::new(body.x, y, body.width, 2), CHOICE, i);
            y += 3;
        }
        for note in &self.notes {
            surface.line(
                Rect::new(body.x, y, body.width, 1),
                &Line::from_spans([Span::role(shown(note), Role::Error)]),
            );
            y += 1;
        }
        let buttons = body.bottom().saturating_sub(2);
        if buttons >= y && !self.choices.is_empty() {
            let add = if self.then.is_some() {
                "Add and send"
            } else {
                "Add"
            };
            crate::render_backend::modal::draw_buttons(
                surface,
                Rect::new(body.x, buttons, body.width, 1),
                &[add, "Cancel"],
                Some(0),
                BUTTON,
            );
        }
        let keys = if self.choices.len() > 1 {
            "Enter adds   1/2 or Up/Down choose   Esc adds nothing"
        } else {
            "Enter adds   Esc adds nothing"
        };
        surface.line(
            Rect::new(body.x, body.bottom().saturating_sub(1), body.width, 1),
            &Line::from_spans([Span::role(keys, Role::Muted)]),
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Up/Down".to_owned(), "choose"),
            ("Enter".to_owned(), "add"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}

/// `S`: asks to add the selected flow's origin to scope.
pub fn add_selected(app: &mut App) -> Cmd<Msg> {
    // bn-11e7: while the scope offer shows, `S` is its dialog.
    if let Some(cmd) = crate::shell::scope_offer::open_offer(app) {
        return cmd;
    }
    let Some(row) = app.selected_row() else {
        app.toast(
            Level::Info,
            "No flow is selected, so there is no origin to add",
        );
        return Cmd::None;
    };
    let Some(host) = row.host.as_deref() else {
        app.toast(
            Level::Error,
            "The selected flow has no host to add to scope",
        );
        return Cmd::None;
    };
    match choices_for(host, row.scheme.as_deref(), row.port) {
        Ok(choices) => {
            let dialog = AddDialog {
                handle: app.scope.clone(),
                title: "Add to scope".to_owned(),
                prompt: format!("Add the destination of flow {} to scope?", row.id),
                choices,
                selected: 0,
                then: None,
                notes: Vec::new(),
            };
            app.open(dialog);
        }
        Err(e) => app.toast(Level::Error, &format!("Cannot add `{host}` to scope: {e}")),
    }
    // bn-11e7: the suggestions are read again when the dialog opens.
    crate::shell::scope_offer::refresh(app)
}

/// The entry a refusal's host names, only when it is that host exactly: no
/// wildcard, subdomain mode, scheme, port or path (bn-e3up). The dialog adds
/// this entry and nothing wider.
fn exact_entry(host: &str) -> Result<ScopeEntry, EntryError> {
    let entry = ScopeEntry::parse(&host_text(host))?;
    if !matches!(entry.host(), HostPattern::Exact(_)) {
        return Err(EntryError::Wildcard);
    }
    if entry.scheme().is_some() || entry.port().is_some() {
        return Err(EntryError::PortInHost);
    }
    if entry.path().as_str() != "/*" {
        return Err(EntryError::PathInUrl);
    }
    Ok(entry)
}

/// The refusal dialog "Add <host> to scope and send?".
///
/// Confirming runs `scope add <host>` and then delivers `then` (the editor's
/// send); Escape adds nothing and delivers nothing. For bn-14o and bn-317,
/// instead of a banner.
///
/// # Errors
///
/// [`EntryError`] when `host` is not one exact host (a wildcard, a port, a
/// path, a bad name); nothing is opened.
pub fn offer_add_and_send(app: &mut App, host: &str, then: Msg) -> Result<(), EntryError> {
    open_refusal(app, host, Some(Cont::Msg(then)))
}

/// [`offer_add_and_send`] for a send that holds everything it will do: `run`
/// is called once when the add has worked, and reads no state of the UI that
/// can have changed since the dialog opened (bn-e3up).
///
/// # Errors
///
/// As [`offer_add_and_send`].
pub fn offer_add_and_send_with(app: &mut App, host: &str, run: RetryFn) -> Result<(), EntryError> {
    open_refusal(app, host, Some(Cont::Retry(run)))
}

/// The dialog that only adds `host`: the refused call is not sent again.
///
/// # Errors
///
/// As [`offer_add_and_send`].
pub fn offer_add_only(app: &mut App, host: &str) -> Result<(), EntryError> {
    open_refusal(app, host, None)
}

fn open_refusal(app: &mut App, host: &str, then: Option<Cont>) -> Result<(), EntryError> {
    let entry = exact_entry(host)?;
    let (prompt, label) = if then.is_some() {
        (format!("Add {host} to scope and send?"), "Add and send")
    } else {
        (
            format!("Add {host} to scope? It is not sent again: do it again after."),
            "Add",
        )
    };
    let dialog = AddDialog {
        handle: app.scope.clone(),
        title: "Not in scope".to_owned(),
        prompt,
        choices: vec![Choice::new(label, entry)],
        selected: 0,
        then,
        notes: Vec::new(),
    };
    app.open(dialog);
    Ok(())
}

/// A send the engine refused for scope: opens the dialog.
///
/// The dialog is the same "Add <host> to scope and send?" for every action.
/// It opens when `error` is an out-of-scope refusal whose fix names one
/// exact host. `retry` is what runs after the add worked (the action again,
/// once); it belongs to this dialog alone, so Escape drops it and no other
/// dialog runs it. With `None` the dialog only adds the host and says so.
/// Returns false, and opens nothing, for any other refusal (a pass, a stop,
/// a window, a narrower entry than a host), so the caller shows it as before.
///
/// What `retry` sends must be concrete: the ids a selector named when the
/// call was first sent ([`freeze`]), never the selector read again. An
/// action that is not safe to repeat blind makes `retry` ask again rather
/// than send: the add comes first, the action's own confirmation after.
pub fn offer_retry(app: &mut App, error: &CommandError, retry: Option<RetryFn>) -> bool {
    if error.reason() != OutOfScope::CODE {
        return false;
    }
    let Some(host) = fix_host(error.fix()) else {
        return false;
    };
    open_refusal(app, &host, retry.map(Cont::Retry)).is_ok()
}

/// Whether a refusal proves the call sent no request, so the whole call may
/// run again after the add (bn-e3up).
///
/// Only the engine knows: it counts every request the call wrote (source
/// fetches, logins, steps) and says so in the `requests-sent` advice. `0`
/// proves it; a larger count, an unreadable one, or no advice does not, for
/// every command. Nothing is guessed from the command's name: the dialog
/// then only adds the host.
#[must_use]
pub fn proves_nothing_sent(error: &CommandError) -> bool {
    error
        .advice()
        .iter()
        .find(|a| a.kind == teapot_api::registry::REQUESTS_SENT)
        .is_some_and(|a| a.message.trim() == "0")
}

/// `args` of `command` with every flow selector replaced by the id it names
/// now.
///
/// Only the arguments the command declares as flow selectors are looked at
/// (`ArgHint::flow`); every other value, whatever it says, is kept as it
/// is. `@sel` is the selected flow; `None` when a selector cannot be fixed
/// (`@last`, `@-2`, `@sel:<client>`, or no selection). A declared list is
/// frozen part by part.
#[must_use]
pub fn freeze(app: &App, command: &str, args: &Value) -> Option<Value> {
    use teapot_api::commands::clients::selector_args;
    let declared = selector_args(command);
    let Value::Object(map) = args else {
        return Some(args.clone());
    };
    let one = |part: &str| -> Option<String> {
        let trimmed = part.trim();
        if !trimmed.starts_with('@') || trimmed.contains(char::is_whitespace) {
            return Some(part.to_owned());
        }
        if trimmed == "@sel" {
            app.selected_flow().map(|id| id.to_string())
        } else {
            None
        }
    };
    let text = |value: &str, list: bool| -> Option<String> {
        if list && value.contains(',') {
            value
                .split(',')
                .map(one)
                .collect::<Option<Vec<_>>>()
                .map(|parts| parts.join(","))
        } else {
            one(value)
        }
    };
    let mut out = serde_json::Map::new();
    for (name, value) in map {
        let list = declared
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, kind)| *kind == teapot_api::registry::SelectorKind::FlowList);
        let frozen = match (list, value) {
            (Some(list), Value::String(s)) => Value::String(text(s, list)?),
            (Some(list), Value::Array(items)) => Value::Array(
                items
                    .iter()
                    .map(|item| match item {
                        Value::String(s) => text(s, list).map(Value::String),
                        other => Some(other.clone()),
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
            _ => value.clone(),
        };
        out.insert(name.clone(), frozen);
    }
    Some(Value::Object(out))
}

// ---- carrying out a change ---------------------------------------------------

fn add_call(entry: &ScopeEntry) -> Call {
    let mut args = json!({
        "target": entry.target_text(),
        "subdomains": matches!(entry.host(), HostPattern::WithSubdomains(_)),
    });
    if entry.path().as_str() != "/*" {
        args["path"] = json!(entry.path().as_str());
    }
    Call::new("scope.add", args)
}

fn remove_call(row: &ScopeRow) -> Call {
    let mut args = json!({"target": row.entry, "subdomains": row.subdomains});
    if row.path != "/*" {
        args["path"] = json!(row.path);
    }
    Call::new("scope.remove", args)
}

fn list_call() -> Call {
    Call::new("scope.list", json!({}))
}

/// Runs the change a dialog confirmed; nothing when no dialog did.
pub fn apply(app: &mut App) -> Cmd<Msg> {
    let picked = app.scope.lock().picked.take();
    match picked {
        None => Cmd::None,
        Some(Pick::Add { entry, then }) => {
            let mut call = add_call(&entry);
            if let Some(then) = then {
                let mut s = app.scope.lock();
                s.last_op += 1;
                call.op = s.last_op;
                s.conts.insert(call.op, then);
            }
            actions::run_call(app, ADDED, call)
        }
        Some(Pick::Remove(row)) => actions::run_call(app, REMOVED, remove_call(&row)),
    }
}

/// Takes the rows of a `scope.list` reply; false when it was not one.
fn take_list(app: &App, done: &CommandDone) -> bool {
    let Ok(envelope) = &done.result else {
        return false;
    };
    let Some(rows) = rows_of(&envelope.value) else {
        tracing::warn!("scope.list: the reply is not a list of entries");
        return false;
    };
    app.scope.lock().rows = rows;
    true
}

/// The entries a `scope.list` reply holds.
pub(crate) fn rows_of(value: &Value) -> Option<Vec<ScopeRow>> {
    let value = match value {
        Value::Object(map) => map.get("scope").cloned().unwrap_or(Value::Null),
        other => other.clone(),
    };
    teapot_api::registry::from_wire(value).ok()
}

/// A command this module started has finished (called from
/// `actions::on_done`). Returns what to do next.
pub(crate) fn on_done(app: &mut App, done: &CommandDone) -> Cmd<Msg> {
    match done.action {
        ADDED => {
            // The continuation of this add, and no other (bn-e3up); a failed
            // add drops it.
            let then = app.scope.lock().conts.remove(&done.call.op);
            if done.result.is_err() {
                return Cmd::None;
            }
            let then = match then {
                Some(Cont::Msg(msg)) => Cmd::Msg(msg),
                Some(Cont::Retry(run)) => run(app),
                None => Cmd::None,
            };
            Cmd::Batch(vec![
                actions::run_call(app, SYNC, list_call()),
                then,
                // bn-11e7: scope is not empty any more: no offer, until a
                // read says otherwise.
                crate::shell::scope_offer::note_added(app),
            ])
        }
        REMOVED if done.result.is_ok() => actions::run_call(app, SYNC, list_call()),
        SYNC => {
            take_list(app, done);
            Cmd::None
        }
        SHOW => {
            app.scope.lock().opening = false;
            if take_list(app, done) {
                let list = ScopeList::new(app.scope.clone());
                app.open(list);
            }
            Cmd::None
        }
        _ => Cmd::None,
    }
}

// ---- the scope list ----------------------------------------------------------

/// The scope list: Up/Down move, `d` removes the entry under the cursor.
pub struct ScopeList {
    handle: ScopeHandle,
    selected: usize,
}

impl std::fmt::Debug for ScopeList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeList")
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl ScopeList {
    const fn new(handle: ScopeHandle) -> Self {
        Self {
            handle,
            selected: 0,
        }
    }

    fn clamp(&mut self, len: usize) {
        self.selected = self.selected.min(len.saturating_sub(1));
    }
}

impl Modal<Msg> for ScopeList {
    fn name(&self) -> &'static str {
        actions::SCOPE
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let rows = self.handle.rows();
        self.clamp(rows.len());
        match event {
            Event::Key(key) => match (key.code, key.typed()) {
                (KeyCode::Esc, _) | (_, Some('q' | 's')) => Handled::Close,
                (KeyCode::Down, _) | (_, Some('j')) => {
                    self.selected = (self.selected + 1).min(rows.len().saturating_sub(1));
                    Handled::Consumed
                }
                (KeyCode::Up, _) | (_, Some('k')) => {
                    self.selected = self.selected.saturating_sub(1);
                    Handled::Consumed
                }
                (KeyCode::Delete, _) | (_, Some('d' | 'x')) => {
                    let Some(row) = rows.get(self.selected) else {
                        return Handled::Consumed;
                    };
                    self.handle.lock().picked = Some(Pick::Remove(row.clone()));
                    Handled::Emit(Msg::Action(APPLY))
                }
                _ => Handled::Consumed,
            },
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => {
                if let Some(hit) = m.hit.filter(|h| h.target == ENTRY) {
                    self.selected = hit.index.min(rows.len().saturating_sub(1));
                }
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let rows = self.handle.rows();
        let width = 76.min(screen.width.saturating_sub(2)).max(30);
        let wanted = u16::try_from(rows.len().max(2)).unwrap_or(u16::MAX);
        let height = wanted
            .saturating_add(5)
            .min(screen.height.saturating_sub(2));
        let area = screen.centered(width, height);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Scope", Style::new());
        let body = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        if rows.is_empty() {
            surface.text(
                body,
                &[
                    Line::from_spans([Span::role("Scope is empty.", Role::Warning)]),
                    Line::from_spans([Span::role(
                        "teapot refuses all traffic it originates. Select a flow and press S.",
                        Role::Muted,
                    )]),
                ],
                Wrap::Word,
            );
        }
        let selected = self.selected.min(rows.len().saturating_sub(1));
        for (i, row) in rows.iter().enumerate() {
            let Ok(y) = u16::try_from(i) else { break };
            let line = body.row(y);
            if line.y >= body.bottom() {
                break;
            }
            let role = if i == selected {
                Role::Selected
            } else {
                Role::Text
            };
            let mut spans = vec![Span::role(shown(&row.entry), role)];
            if row.subdomains {
                spans.push(Span::role("  with subdomains", Role::Muted));
            }
            if row.path != "/*" {
                spans.push(Span::role(
                    format!("  path {}", shown(&row.path)),
                    Role::Muted,
                ));
            }
            surface.line(line, &Line::from_spans(spans));
            surface.record_hit(line, ENTRY, i);
        }
        surface.line(
            Rect::new(body.x, body.bottom(), body.width, 1),
            &Line::from_spans([Span::role(
                "Up/Down choose   d removes   Esc closes",
                Role::Muted,
            )]),
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Up/Down".to_owned(), "choose"),
            ("d".to_owned(), "remove"),
            ("Esc".to_owned(), "close"),
        ]
    }
}

/// `s`: lists the scope. The list opens when `scope.list` answers.
pub fn open(app: &mut App) -> Cmd<Msg> {
    if std::mem::replace(&mut app.scope.lock().opening, true) {
        return Cmd::None;
    }
    Cmd::Batch(vec![
        actions::run_call(app, SHOW, list_call()),
        // bn-11e7: the suggestions are read again when the dialog opens.
        crate::shell::scope_offer::refresh(app),
    ])
}
