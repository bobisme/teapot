//! The scope offer and the colour of suggested hosts (plan 4; bn-11e7).
//!
//! When scope is empty and a suggestion exists, one line on the status row
//! ("Scope is empty. Add `https://app.example.com`? S") opens the M2 scope
//! dialog (bn-2to) pre-filled with the suggestion; accepting runs `scope.add`
//! through the registry, the command the CLI shows, and nothing else. `X`
//! dismisses the offer for that host. Suggested hosts are drawn apart from
//! in-scope ones in the flow table (`◇` and the accent colour, against `●`
//! and green), so the hint is never taken for confirmed scope.
//!
//! # Where the suggestions come from
//!
//! The TUI asks `scope.suggest` and `scope.list` through the command client
//! (the engine's own hint snapshot refreshes only when `scope.suggest` runs):
//! on the first tick, every [`POLL_EVERY`], when the scope dialog opens and
//! after an add. The read runs on a worker and a failed read changes nothing,
//! so a missing engine shows no offer and no toast.
//!
//! # A suggestion is an offer
//!
//! Nothing here changes scope. A suggestion the pass cannot cover is listed
//! in the dialog with its reason and cannot be chosen. A dismissed host stays
//! dismissed for as long as this TUI runs on the project; it is not stored.
//!
//! Owner: bn-11e7.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::scope_suggest::Suggestion;
use teapot_core::scope::ScopeEntry;

use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::overlays::scope::{AddDialog, rows_of};
use crate::render_backend::{Cmd, Line, Rect, Role, Span, Surface};
use crate::shell::toasts::Level;

/// The action that applies a finished read of the suggestions.
pub const REFRESHED: &str = "scope.offer-refreshed";
/// The action that dismisses the offer.
pub const DISMISS: &str = "scope.offer-dismiss";

/// How often the suggestions are read again.
pub const POLL_EVERY: Duration = Duration::from_secs(5);

/// The file in the project directory that keeps the dismissed hosts.
pub const FILE_NAME: &str = "tui-scope-offer.json";

/// Most dismissed hosts kept; the oldest names go first.
const MAX_DISMISSED: usize = 500;

fn read_dismissed(path: &Path) -> BTreeSet<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return BTreeSet::new();
    };
    map.get("dismissed")
        .and_then(Value::as_array)
        .map_or_default(|hosts| {
            hosts
                .iter()
                .filter_map(Value::as_str)
                .take(MAX_DISMISSED)
                .map(str::to_owned)
                .collect()
        })
}

impl App {
    /// Keeps the dismissed offers in `path` (the project directory's
    /// [`FILE_NAME`]) and starts from what is there; a missing or unreadable
    /// file means nothing was dismissed.
    #[must_use]
    pub fn with_scope_offer_file(self, path: PathBuf) -> Self {
        {
            let mut s = self.offer.lock();
            s.dismissed = read_dismissed(&path);
            s.file = Some(path);
        }
        self
    }
}

/// What a read brought back; `None` for a call that failed.
#[derive(Debug, Default)]
struct Arrival {
    scope: Option<Vec<teapot_api::commands::scope::ScopeRow>>,
    suggestions: Option<Vec<Suggestion>>,
}

#[derive(Debug, Default)]
struct State {
    suggestions: Vec<Suggestion>,
    /// Whether scope has been listed, and whether it was empty.
    scope_empty: Option<bool>,
    dismissed: BTreeSet<String>,
    /// Where the dismissed hosts are kept, if anywhere.
    file: Option<PathBuf>,
    polling: bool,
    since_poll: Option<Duration>,
    every: Option<Duration>,
    inbox: Option<Arrival>,
    /// The filter the suggestion put on the flow table (bn-e3up).
    filtered: Option<String>,
    /// The person undid that filter: it stays off while the offer shows.
    filter_undone: bool,
}

/// What the offer knows. Cloning gives another handle to the same state.
#[derive(Debug, Clone, Default)]
pub struct OfferHandle(Arc<Mutex<State>>);

/// What the offer line says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    /// This origin can be added.
    Add(String),
    /// The pass cannot cover this host, for this reason.
    Refused(String, String),
}

impl OfferHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The offer showing now: only while scope is empty, the best suggestion
    /// that is not dismissed and can be added, else the first that is
    /// refused.
    #[must_use]
    pub fn current(&self) -> Option<Offer> {
        let s = self.lock();
        if s.scope_empty != Some(true) {
            return None;
        }
        let open = |x: &&Suggestion| !s.dismissed.contains(&x.host);
        s.suggestions
            .iter()
            .filter(open)
            .find(|x| x.add.is_some())
            .map(|x| Offer::Add(x.entry.clone()))
            .or_else(|| {
                s.suggestions.iter().filter(open).find_map(|x| {
                    x.refused
                        .as_ref()
                        .map(|why| Offer::Refused(x.host.clone(), why.clone()))
                })
            })
    }

    /// The hosts of the last suggestion, lower case: what the flow table
    /// colours.
    #[must_use]
    pub fn hosts(&self) -> BTreeSet<String> {
        self.lock()
            .suggestions
            .iter()
            .map(|x| x.host.to_ascii_lowercase())
            .collect()
    }

    /// The suggestions as last read.
    #[must_use]
    pub fn suggestions(&self) -> Vec<Suggestion> {
        self.lock().suggestions.clone()
    }

    /// bn-oy72: true once scope was read and has an entry (the session
    /// offer is only for in-scope hosts, so it reads nothing before).
    #[must_use]
    pub fn scope_has_entries(&self) -> bool {
        self.lock().scope_empty == Some(false)
    }

    /// Sets the period of the slow read (default [`POLL_EVERY`]); for tests.
    pub fn set_poll_every(&self, every: Duration) {
        self.lock().every = Some(every);
    }
}

/// Starts a read of scope and suggestions, unless one runs.
pub fn refresh(app: &App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    {
        let mut s = app.offer.lock();
        s.since_poll = Some(Duration::ZERO);
        if s.polling {
            return Cmd::None;
        }
        s.polling = true;
    }
    let handle = app.offer.clone();
    Cmd::task(move || {
        let scope = client
            .call(&Call::new("scope.list", json!({})))
            .ok()
            .and_then(|e| rows_of(&e.value));
        let suggestions = client
            .call(&Call::new("scope.suggest", json!({})))
            .ok()
            .and_then(|e| suggestions_of(&e.value));
        handle.lock().inbox = Some(Arrival { scope, suggestions });
        Msg::Action(REFRESHED)
    })
}

fn suggestions_of(value: &Value) -> Option<Vec<Suggestion>> {
    let value = match value {
        Value::Object(map) => map.get("suggestions").cloned().unwrap_or(Value::Null),
        other => other.clone(),
    };
    teapot_api::registry::from_wire(value).ok()
}

/// The tick: the first reads at once, then every [`POLL_EVERY`].
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    let mut s = app.offer.lock();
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
    let arrival = {
        let mut s = app.offer.lock();
        s.polling = false;
        s.inbox.take()
    };
    let Some(arrival) = arrival else {
        return Cmd::None;
    };
    if let Some(rows) = arrival.scope {
        app.offer.lock().scope_empty = Some(rows.is_empty());
        app.scope.set_rows(rows);
    }
    if let Some(suggestions) = arrival.suggestions {
        app.offer.lock().suggestions = suggestions;
    }
    let hosts = app.offer.hosts();
    app.flows.set_suggested(hosts);
    sync_filter(app)
}

/// Most hosts one suggestion filter names.
const FILTER_HOSTS: usize = 5;

/// The filter text for the hosts the offer would add (`host:a or host:b`),
/// or `None` when no offer shows.
fn suggestion_filter(offer: &OfferHandle) -> Option<String> {
    offer.current()?;
    let hosts: Vec<String> = {
        let s = offer.lock();
        s.suggestions
            .iter()
            .filter(|x| x.add.is_some() && !s.dismissed.contains(&x.host))
            .map(|x| x.host.to_ascii_lowercase())
            .filter(|h| {
                !h.is_empty()
                    && h.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            })
            .take(FILTER_HOSTS)
            .collect()
    };
    if hosts.is_empty() {
        return None;
    }
    let text = hosts
        .iter()
        .map(|h| format!("host:{h}"))
        .collect::<Vec<_>>()
        .join(" or ");
    teapot_core::filter::Filter::parse(&text).ok()?;
    Some(text)
}

/// bn-e3up: while the offer shows, the flow table is filtered to the
/// suggested hosts (plan 4: a suggestion colours and filters the view at
/// once). Rules:
///
/// - Only an empty filter is replaced: a filter the person typed is never
///   overwritten (the hosts stay coloured).
/// - The filter lasts as long as the offer: an add or a dismissal ends the
///   offer and takes the filter off, if it is still the one in force.
/// - [`UNDO`] takes it off at once and keeps it off until the offer is gone
///   (it is never put back behind the person's back).
/// - The bar marks it ("◇ scope suggestion") and the footer shows the key.
pub(crate) fn sync_filter(app: &mut App) -> Cmd<Msg> {
    let wanted = suggestion_filter(&app.offer);
    let (held, undone) = {
        let mut s = app.offer.lock();
        if wanted.is_none() {
            s.filter_undone = false;
        }
        (s.filtered.clone(), s.filter_undone)
    };
    let in_force = app.filter.in_force();
    match (wanted, held) {
        (Some(text), held) if !undone => {
            if held.as_deref() == Some(text.as_str()) && in_force == text {
                return Cmd::None;
            }
            // Never over a filter the person set.
            let ours = held.as_deref() == Some(in_force.as_str());
            if !in_force.is_empty() && !ours {
                return Cmd::None;
            }
            app.offer.lock().filtered = Some(text.clone());
            app.filter.set_suggestion(Some(text.clone()));
            crate::overlays::filter_bar::apply_quiet(app, &text).unwrap_or(Cmd::None)
        }
        (_, Some(text)) => {
            // The offer is gone, or the person undid it: off, when still ours.
            app.offer.lock().filtered = None;
            app.filter.set_suggestion(None);
            if in_force == text {
                crate::overlays::filter_bar::apply_quiet(app, "").unwrap_or(Cmd::None)
            } else {
                Cmd::None
            }
        }
        _ => Cmd::None,
    }
}

/// The key that undoes the suggestion's filter.
pub const UNDO: &str = "scope.offer-unfilter";

/// [`UNDO`]: shows every flow again; the hosts stay coloured and the offer
/// stays.
pub fn undo_filter(app: &mut App) -> Cmd<Msg> {
    if !app.filter.suggestion_active() {
        return Cmd::None;
    }
    app.offer.lock().filter_undone = true;
    sync_filter(app)
}

/// Leaves the undo key out of the footer unless the suggestion's filter is
/// in force; then it leads, so a narrow footer still shows it.
pub(crate) fn footer(app: &App, keys: &mut Vec<crate::app::keymap::FooterKey>) {
    let Some(at) = keys.iter().position(|k| k.action == UNDO) else {
        return;
    };
    let key = keys.remove(at);
    if app.filter.suggestion_active() {
        keys.insert(0, key);
    }
}

/// `S` while an offer shows: opens the scope dialog on the suggestion.
/// `None` when no offer shows (the caller opens its own dialog).
pub(crate) fn open_offer(app: &mut App) -> Option<Cmd<Msg>> {
    app.offer.current()?;
    let (choices, notes) = {
        let s = app.offer.lock();
        let open = |x: &&Suggestion| !s.dismissed.contains(&x.host);
        let mut choices = Vec::new();
        if let Some(x) = s.suggestions.iter().filter(open).find(|x| x.add.is_some()) {
            if let Ok(entry) = ScopeEntry::parse(&x.entry) {
                choices.push(("Exact origin", entry));
            }
            if x.add_subdomains.is_some()
                && let Ok(entry) = ScopeEntry::parse(&x.host).and_then(ScopeEntry::with_subdomains)
            {
                choices.push(("With subdomains", entry));
            }
        }
        let notes: Vec<String> = s
            .suggestions
            .iter()
            .filter(open)
            .filter_map(|x| {
                x.refused.as_ref().map(|why| {
                    format!(
                        "Cannot add {}: {why}",
                        crate::shell::toasts::escape(&x.host)
                    )
                })
            })
            .take(3)
            .collect();
        drop(s);
        (choices, notes)
    };
    app.open(AddDialog::offer(app.scope.clone(), choices, notes));
    Some(refresh(app))
}

/// An add worked: scope is not empty, so the offer goes at once (the next
/// read confirms).
pub fn note_added(app: &mut App) -> Cmd<Msg> {
    app.offer.lock().scope_empty = Some(false);
    sync_filter(app)
}

/// `X`: dismisses the offer for its host, for good in this project. With
/// no scope offer, the session offer that shares its row (bn-oy72).
pub fn dismiss(app: &mut App) -> Cmd<Msg> {
    if app.offer.current().is_none() && crate::shell::session_offer::dismiss(app) {
        return Cmd::None;
    }
    let host = {
        let s = app.offer.lock();
        let open = |x: &&Suggestion| !s.dismissed.contains(&x.host);
        s.suggestions
            .iter()
            .filter(open)
            .find(|x| x.add.is_some())
            .or_else(|| s.suggestions.iter().find(open))
            .map(|x| x.host.clone())
    };
    match host {
        Some(host) if app.offer.current().is_some() => {
            let saved = {
                let mut s = app.offer.lock();
                s.dismissed.insert(host);
                while s.dismissed.len() > MAX_DISMISSED {
                    s.dismissed.pop_first();
                }
                s.file.as_ref().map(|path| {
                    let hosts: Vec<&String> = s.dismissed.iter().collect();
                    crate::views::flows::noise::write_json(path, &json!({ "dismissed": hosts }))
                })
            };
            if let Some(Err(e)) = saved {
                app.toast(
                    Level::Error,
                    &format!("The dismissed offer could not be kept: {e}"),
                );
            }
        }
        _ => {
            app.toast(Level::Info, "There is no scope offer to dismiss");
            return Cmd::None;
        }
    }
    sync_filter(app)
}

/// Draws the offer on `area` (the status row) when one shows.
pub fn draw(offer: &OfferHandle, surface: &mut Surface<'_, '_>, area: Rect) {
    let line = match offer.current() {
        None => return,
        Some(Offer::Add(entry)) => Line::from_spans([
            Span::raw(" "),
            Span::role("Scope is empty. ", Role::Warning),
            Span::raw("Add "),
            Span::role(crate::shell::toasts::escape(&entry), Role::Accent),
            Span::raw("? "),
            Span::role("S", Role::Accent),
            Span::role(" opens   ", Role::Muted),
            Span::role("X", Role::Accent),
            Span::role(" dismisses", Role::Muted),
        ]),
        Some(Offer::Refused(host, why)) => Line::from_spans([
            Span::raw(" "),
            Span::role("Scope is empty. ", Role::Warning),
            Span::role(
                format!(
                    "The pass cannot cover {}: {why}",
                    crate::shell::toasts::escape(&host)
                ),
                Role::Error,
            ),
            Span::role("  X dismisses", Role::Muted),
        ]),
    };
    surface.line(area, &line);
}
