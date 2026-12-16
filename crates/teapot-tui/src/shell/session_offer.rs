//! The session offer (plan 4; bn-oy72).
//!
//! When an in-scope login, or a bearer token, is seen that no session holds,
//! one line on the offer row (the scope offer's row, bn-11e7; that offer
//! wins while scope is empty, and this one shows only for in-scope hosts,
//! so the two do not meet) says so: "Session: login at POST
//! `http://app` seen. `c` saves it   `X` dismisses". `c` opens the `:`
//! line with the command the engine offers (`sessions capture NAME --from
//! ID`), so the name can be changed before Enter runs it; nothing is saved
//! without that Enter. `X` dismisses the offer for good in this project.
//!
//! # Where the offers come from
//!
//! The engine's own advice: `flows list in:scope` answers with a
//! `session-offer` advice entry per login or token no session holds
//! (`teapot_engine::sessions::offer`), the same line an agent reads. The
//! TUI asks once the scope offer's read found scope has an entry, then
//! every [`POLL_EVERY`]; the read runs on a worker and a failed read
//! changes nothing. An offer whose flow has left
//! the rows read (older traffic) stays until it is dismissed or saved; one
//! whose flow is still among them and is no longer offered (a session holds
//! it now) goes.
//!
//! # Scope
//!
//! Every offer is for an in-scope flow, checked again by its flow ID
//! (bn-oy72 review): an offer kept from an earlier read is looked up with
//! `in:scope` at each read, and the offer `c` opens is looked up once more
//! before its command opens. One whose flow is out of scope now (the
//! operator removed or narrowed scope) goes; a lookup that fails drops it
//! too. While scope has no entry, no offer is kept.
//!
//! An offer is keyed by its subject: the advice message up to `: flow `
//! (`login at POST http://app`, `bearer token 1a2b3c4d on http://api`),
//! which names no path and no value and stays the same from one flow of
//! the same login or token to the next. A dismissal is kept in the project
//! as a fingerprint of the subject ([`dismissal_key`]), never its text.
//!
//! Owner: bn-oy72.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::Advice;

use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::cols::display_cols;
use crate::render_backend::grid::{escape, fit};
use crate::render_backend::{Cmd, Line, Rect, Role, Span, Surface};
use crate::shell::toasts::Level;

/// The action that applies a finished read.
pub const REFRESHED: &str = "sessions.offer-refreshed";
/// The action that opens the offered command.
pub const ACCEPT: &str = "sessions.offer-capture";

/// How often the offers are read again.
pub const POLL_EVERY: Duration = Duration::from_secs(5);

/// The file in the project directory that keeps the dismissed offers, as
/// fingerprints of their subjects ([`dismissal_key`]).
pub const FILE_NAME: &str = "tui-session-offer.json";

/// The advice type of an offer.
pub const ADVICE: &str = "session-offer";

/// Rows read for offers.
pub const ROWS: u64 = 100;

/// Most dismissed subjects kept; the oldest go first.
const MAX_DISMISSED: usize = 500;

/// Most offers kept.
const MAX_OFFERS: usize = 16;

/// One offer, as the engine's advice gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// What is offered (the module docs, "keyed").
    pub subject: String,
    /// The flow it was seen on.
    pub flow: u64,
    /// The command that saves it, without `teapot `.
    pub command: String,
}

impl Offer {
    /// The offer an advice entry makes, if it is one.
    #[must_use]
    pub fn of(advice: &Advice) -> Option<Self> {
        if advice.kind != ADVICE {
            return None;
        }
        let (subject, rest) = advice.message.split_once(": flow ")?;
        let flow = rest
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()?;
        let command = advice.command.as_deref()?;
        let command = command.strip_prefix("teapot ").unwrap_or(command);
        // The `:` line names its own project.
        let command = command.split(" --project ").next().unwrap_or(command);
        Some(Self {
            subject: subject.to_owned(),
            flow,
            command: command.to_owned(),
        })
    }
}

#[derive(Debug, Default)]
struct Arrival {
    /// The offers of the rows read, then the kept ones still in scope.
    offers: Vec<Offer>,
}

/// The offer `c` asked to open, and whether its flow is in scope now.
#[derive(Debug)]
struct Checked {
    offer: Offer,
    in_scope: bool,
}

#[derive(Debug, Default)]
struct State {
    offers: Vec<Offer>,
    dismissed: BTreeSet<String>,
    file: Option<PathBuf>,
    polling: bool,
    since_poll: Option<Duration>,
    every: Option<Duration>,
    inbox: Option<Arrival>,
    checked: Option<Checked>,
}

/// What the offer knows. Cloning gives another handle to the same state.
#[derive(Debug, Clone, Default)]
pub struct SessionOfferHandle(Arc<Mutex<State>>);

impl SessionOfferHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The offer showing now: the newest that is not dismissed.
    #[must_use]
    pub fn current(&self) -> Option<Offer> {
        let s = self.lock();
        s.offers
            .iter()
            .find(|o| !s.dismissed.contains(&dismissal_key(&o.subject)))
            .cloned()
    }

    /// Sets the period of the read (default [`POLL_EVERY`]); for tests.
    pub fn set_poll_every(&self, every: Duration) {
        self.lock().every = Some(every);
    }
}

/// What the dismissal file keeps for an offer (bn-oy72): a fingerprint of
/// its subject, never the subject.
#[must_use]
pub fn dismissal_key(subject: &str) -> String {
    teapot_core::session::login::fingerprint(subject.as_bytes())
}

/// True when `entry` is a key [`dismissal_key`] makes.
fn is_key(entry: &str) -> bool {
    entry.len() == teapot_core::session::login::FINGERPRINT_LEN
        && entry
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_dismissed(path: &Path) -> BTreeSet<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return BTreeSet::new();
    };
    map.get("dismissed")
        .and_then(Value::as_array)
        .map_or_default(|subjects| {
            subjects
                .iter()
                .filter_map(Value::as_str)
                .take(MAX_DISMISSED)
                // A subject an older file kept as text becomes its key, so
                // the next write keeps no subject.
                .map(|entry| {
                    if is_key(entry) {
                        entry.to_owned()
                    } else {
                        dismissal_key(entry)
                    }
                })
                .collect()
        })
}

impl App {
    /// Keeps the dismissed session offers in `path` (the project
    /// directory's [`FILE_NAME`]) and starts from what is there.
    #[must_use]
    pub fn with_session_offer_file(self, path: PathBuf) -> Self {
        {
            let mut s = self.session_offer.lock();
            s.dismissed = read_dismissed(&path);
            s.file = Some(path);
        }
        self
    }

    /// The session offer (bn-oy72).
    #[must_use]
    pub const fn session_offer(&self) -> &SessionOfferHandle {
        &self.session_offer
    }
}

/// The flow IDs of a `flows.list` answer.
fn row_ids(value: &Value) -> Vec<u64> {
    let rows = match value {
        Value::Object(map) => map.get("flows").cloned().unwrap_or(Value::Null),
        other => other.clone(),
    };
    rows.as_array()
        .map_or_default(|rows| rows.iter().filter_map(|r| r["id"].as_u64()).collect())
}

/// Which of `flows` are in scope now: a lookup by flow ID with `in:scope`.
/// None when the lookup fails.
fn in_scope(client: &crate::app::client::SharedClient, flows: &[u64]) -> Option<BTreeSet<u64>> {
    if flows.is_empty() {
        return Some(BTreeSet::new());
    }
    let read = client
        .call(&Call::new(
            "flows.list",
            json!({"filter": ["in:scope"], "ids": flows}),
        ))
        .ok()?;
    Some(row_ids(&read.value).into_iter().collect())
}

/// The offers a read brings: those of the rows read, then the `kept` ones
/// whose flow is older than the rows, not offered again, and in scope now
/// (module docs). None when the read fails.
fn arrival(client: &crate::app::client::SharedClient, kept: Vec<Offer>) -> Option<Arrival> {
    let read = client
        .call(&Call::new(
            "flows.list",
            json!({"filter": ["in:scope"], "limit": ROWS}),
        ))
        .ok()?;
    let mut offers: Vec<Offer> = read.advice.iter().filter_map(Offer::of).collect();
    let lowest = row_ids(&read.value).into_iter().min().unwrap_or(u64::MAX);
    let kept: Vec<Offer> = kept
        .into_iter()
        .filter(|old| old.flow < lowest && !offers.iter().any(|o| o.subject == old.subject))
        .take(MAX_OFFERS)
        .collect();
    let flows: Vec<u64> = kept.iter().map(|o| o.flow).collect();
    // A lookup that fails keeps none of them.
    let scoped = in_scope(client, &flows).unwrap_or_default();
    offers.extend(kept.into_iter().filter(|o| scoped.contains(&o.flow)));
    offers.truncate(MAX_OFFERS);
    Some(Arrival { offers })
}

/// Starts a read of the offers, unless one runs.
pub fn refresh(app: &App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    {
        let mut s = app.session_offer.lock();
        s.since_poll = Some(Duration::ZERO);
        if s.polling {
            return Cmd::None;
        }
        s.polling = true;
    }
    let handle = app.session_offer.clone();
    let kept = handle.lock().offers.clone();
    Cmd::task(move || {
        // A failed read leaves no arrival, and changes nothing.
        let read = arrival(&client, kept);
        handle.lock().inbox = read;
        Msg::Action(REFRESHED)
    })
}

/// The tick: the first read once scope is known to have an entry (the
/// scope offer's read says so), then every [`POLL_EVERY`]. While scope has
/// no entry, no offer is kept.
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    if !app.offer.scope_has_entries() {
        app.session_offer.lock().offers.clear();
        return Cmd::None;
    }
    let mut s = app.session_offer.lock();
    let since = s.since_poll.map(|since| since.saturating_add(dt));
    if since.is_some() {
        s.since_poll = since;
    }
    let due = since.is_none_or(|since| since >= s.every.unwrap_or(POLL_EVERY) && !s.polling);
    drop(s);
    if due { refresh(app) } else { Cmd::None }
}

/// [`REFRESHED`]: takes in what a read brought (module docs), and opens
/// the command of an offer `c` asked for once its flow is found in scope.
pub fn refreshed(app: &mut App) -> Cmd<Msg> {
    let scoped = app.offer.scope_has_entries();
    let checked = {
        let mut s = app.session_offer.lock();
        if let Some(arrival) = s.inbox.take() {
            s.polling = false;
            s.offers = arrival.offers;
        }
        if !scoped {
            s.offers.clear();
        }
        let checked = s.checked.take();
        if let Some(c) = &checked
            && !(c.in_scope && scoped)
        {
            s.offers.retain(|o| o.flow != c.offer.flow);
        }
        checked
    };
    match checked {
        Some(c) if c.in_scope && scoped => {
            crate::overlays::command_line::open_with(app, &c.offer.command)
        }
        Some(_) => {
            app.toast(
                Level::Info,
                "The offered session's flow is out of scope now; nothing to save",
            );
            Cmd::None
        }
        None => Cmd::None,
    }
}

/// `c`: looks the offer's flow up in scope once more, then opens the `:`
/// line with the offered command ([`refreshed`]).
pub fn accept(app: &mut App) -> Cmd<Msg> {
    let Some(offer) = app.session_offer.current() else {
        app.toast(Level::Info, "There is no session offer to save");
        return Cmd::None;
    };
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let handle = app.session_offer.clone();
    Cmd::task(move || {
        // A lookup that fails does not open it.
        let in_scope =
            in_scope(&client, &[offer.flow]).is_some_and(|ids| ids.contains(&offer.flow));
        handle.lock().checked = Some(Checked { offer, in_scope });
        Msg::Action(REFRESHED)
    })
}

/// `X` while the session offer shows (and no scope offer): dismisses it for
/// good in this project. False when there is none.
pub(crate) fn dismiss(app: &mut App) -> bool {
    let Some(offer) = app.session_offer.current() else {
        return false;
    };
    let saved = {
        let mut s = app.session_offer.lock();
        s.dismissed.insert(dismissal_key(&offer.subject));
        while s.dismissed.len() > MAX_DISMISSED {
            s.dismissed.pop_first();
        }
        s.file.as_ref().map(|path| {
            let subjects: Vec<&String> = s.dismissed.iter().collect();
            crate::views::flows::noise::write_json(path, &json!({ "dismissed": subjects }))
        })
    };
    if let Some(Err(e)) = saved {
        app.toast(
            Level::Error,
            &format!("The dismissed offer could not be kept: {e}"),
        );
    }
    true
}

/// Draws the offer on `area` (the offer row) when one shows.
pub fn draw(offer: &SessionOfferHandle, surface: &mut Surface<'_, '_>, area: Rect) {
    let Some(offer) = offer.current() else {
        return;
    };
    // The keys always show: on a narrow row the words are fewer, then the
    // subject is cut to what is left. The subject is text the engine took
    // from traffic: it is escaped (the grid's escape, so a control or hidden
    // character is shown as what it is), then measured and cut in columns.
    let width = usize::from(area.width);
    let (mut subject, whole) = escape(&offer.subject, width);
    if !whole {
        // Far more text than the row holds: what was read, then the cut.
        subject.push('…');
    }
    let long = (" seen, no session holds it. ", " saves it   ");
    let short = (" seen. ", " saves  ");
    let fixed = |(seen, saves): (&str, &str)| {
        display_cols(" Session: ")
            + display_cols(seen)
            + 1
            + display_cols(saves)
            + display_cols("X dismisses")
    };
    let words = if fixed(long) + display_cols(&subject) <= width {
        long
    } else {
        short
    };
    let room = width.saturating_sub(fixed(words));
    let subject = if display_cols(&subject) <= room {
        subject
    } else {
        // Cut in columns, with the `…`; blanks that pad a wide character
        // that did not fit go.
        fit(&subject, room, None).trim_end().to_owned()
    };
    let line = Line::from_spans([
        Span::raw(" "),
        Span::role("Session: ", Role::Warning),
        Span::role(subject, Role::Accent),
        Span::raw(words.0),
        Span::role("c", Role::Accent),
        Span::role(words.1, Role::Muted),
        Span::role("X", Role::Accent),
        Span::role(" dismisses", Role::Muted),
    ]);
    surface.line(area, &line);
}

#[cfg(test)]
mod tests {
    use teapot_api::registry::AdviceLevel;

    use super::*;

    #[test]
    fn an_offer_is_read_from_the_engines_advice_and_keyed_by_its_subject() {
        let advice = Advice::new(
            AdviceLevel::Info,
            "session-offer",
            "login at POST http://127.0.0.1:8080: flow 12 logged in and no session holds it yet; save it",
        )
        .with_command("teapot sessions capture alice --from 12 --project /tmp/p");
        let offer = Offer::of(&advice).expect("an offer");
        assert_eq!(offer.subject, "login at POST http://127.0.0.1:8080");
        assert_eq!(offer.flow, 12);
        assert_eq!(offer.command, "sessions capture alice --from 12");
        // A second login endpoint on the origin: the flow, not the path.
        let second = Advice::new(
            AdviceLevel::Info,
            "session-offer",
            "login at POST http://127.0.0.1:8080, flow 30: flow 31 logged in and no session holds it yet",
        )
        .with_command("teapot sessions capture flow-31 --from 31");
        let offer = Offer::of(&second).expect("an offer");
        assert_eq!(
            offer.subject,
            "login at POST http://127.0.0.1:8080, flow 30"
        );
        assert_eq!(offer.flow, 31);
        let other = Advice::new(AdviceLevel::Info, "noise", "x: flow 1 y").with_command("teapot x");
        assert_eq!(Offer::of(&other), None);
    }
}
