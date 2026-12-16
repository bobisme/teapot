//! Evidence predicates for the demo tour.
//!
//! Completion comes from engine replies, never from input events. Unknown or
//! incomplete replies do not count as evidence.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::render_backend::Cmd;
use serde_json::{Value, json};
use teapot_api::commands::flows::{FlowRow, FlowsListed};

/// The engine evidence read finished.
pub const REFRESHED: &str = "tour.refreshed";
/// Project-local tour progress file.
pub const FILE_NAME: &str = "tour.json";
const POLL_EVERY: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
struct State {
    enabled: bool,
    file: Option<PathBuf>,
    demo_url: Option<String>,
    demo_proxy: Option<String>,
    done: [bool; 6],
    polling: bool,
    elapsed: Option<Duration>,
    inbox: Option<[bool; 6]>,
    unsaved: bool,
    every: Option<Duration>,
    dock: Dock,
}

/// bn-3ax5: how the tour checklist is shown. It never takes keys: the app's
/// keys work while it is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Dock {
    /// A panel at the bottom of the view: the checklist and the next step.
    #[default]
    Panel,
    /// One line at the bottom of the view: the count and the next step.
    Line,
    /// Not shown.
    Hidden,
}

/// Shared by the app and an open overlay so refreshes appear immediately.
#[derive(Debug, Clone, Default)]
pub struct TourHandle(Arc<Mutex<State>>);

impl TourHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the project opted into the tour.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.lock().enabled
    }

    /// Completion states in checklist order.
    #[must_use]
    pub fn completed(&self) -> [bool; 6] {
        self.lock().done
    }

    pub(super) fn demo_url(&self) -> Option<String> {
        self.lock().demo_url.clone()
    }

    pub(super) fn demo_proxy(&self) -> Option<String> {
        self.lock().demo_proxy.clone()
    }

    /// How the checklist is shown now.
    #[must_use]
    pub fn dock(&self) -> Dock {
        self.lock().dock
    }

    /// Panel, then one line, then hidden, then the panel again. Returns the
    /// new state.
    pub(super) fn cycle_dock(&self) -> Dock {
        let mut state = self.lock();
        state.dock = match state.dock {
            Dock::Panel => Dock::Line,
            Dock::Line => Dock::Hidden,
            Dock::Hidden => Dock::Panel,
        };
        state.dock
    }

    /// Sets the refresh period, for simulator tests.
    pub fn set_poll_every(&self, every: Duration) {
        self.lock().every = Some(every);
    }
}

impl App {
    /// Supplies the demo app address to the open tour. The tour only draws
    /// it, so it is kept escaped (the shared set), ready to measure.
    #[must_use]
    pub fn with_demo_url(self, url: Option<String>) -> Self {
        self.tour.lock().demo_url = url.map(|u| shown(&u));
        self
    }

    /// Supplies the proxy address that the demo browser should use (kept
    /// escaped, like the app address).
    #[must_use]
    pub fn with_demo_proxy(self, proxy: Option<String>) -> Self {
        self.tour.lock().demo_proxy = proxy.map(|p| shown(&p));
        self
    }

    /// Access the project's tour progress.
    #[must_use]
    pub const fn tour(&self) -> &TourHandle {
        &self.tour
    }

    /// Enables the tour and reads completion recorded in the project.
    #[must_use]
    pub fn with_tour(mut self, path: PathBuf) -> Self {
        {
            let mut state = self.tour.lock();
            state.enabled = true;
            state.done = read(&path).unwrap_or_default();
            state.file = Some(path);
        }
        // Do not claim a shortcut in projects where the tour is disabled or
        // override an existing global binding chosen by the user.
        for (key, action, help) in [
            ("t", super::OPEN, super::OPEN_HELP),
            ("T", super::READ, super::READ_HELP),
        ] {
            if let Ok(chord) = crate::render_backend::keys::Chord::parse(key)
                && !self
                    .keymap
                    .keys()
                    .bindings()
                    .iter()
                    .any(|b| b.context.is_none() && b.chord == chord.to_string())
            {
                self.keymap.keys_mut().bind(&chord, None, action, help);
            }
        }
        // bn-3ax5: the checklist starts docked, not as a dialog, so the keys
        // it names work at once.
        self.tour.lock().dock = Dock::Panel;
        self
    }
}

fn read(path: &std::path::Path) -> Option<[bool; 6]> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(4097)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    let values: Vec<bool> = serde_json::from_slice(&bytes).ok()?;
    match values.as_slice() {
        current @ [_, _, _, _, _, _] => {
            let mut done = [false; 6];
            done.copy_from_slice(current);
            Some(done)
        }
        // The four-item tour was intercept, replay, scan, finding-exists.
        // Scan moved to slot 4. A recorded finding did not prove that it was
        // read and exported, so the old fourth bit deliberately does not
        // complete the new final action.
        [intercept, replay, scan, _finding_exists] => {
            Some([*intercept, *replay, false, *scan, false, false])
        }
        _ => None,
    }
}

fn rows(value: Value) -> Option<Vec<FlowRow>> {
    match teapot_api::registry::from_wire::<FlowsListed>(value).ok()? {
        FlowsListed::Rows(rows) => Some(rows),
        FlowsListed::Count(_) => None,
    }
}

fn flow_page(
    client: &SharedClient,
    filter: &str,
    after: Option<&str>,
) -> Option<(Vec<FlowRow>, Option<String>)> {
    let envelope = client
        .call(&Call::new(
            "flows.list",
            json!({"filter":[filter], "limit":1000, "after":after}),
        ))
        .ok()?;
    let next = envelope
        .advice
        .iter()
        .find(|a| a.kind == "next-page")
        .and_then(|a| a.message.strip_prefix("after "))
        .map(str::to_owned);
    Some((rows(envelope.value)?, next))
}

fn job_did_work(value: &Value, minimum_sent: u64) -> bool {
    let rows = value
        .as_array()
        .or_else(|| value.get("jobs").and_then(Value::as_array));
    rows.is_some_and(|rows| {
        rows.iter().any(|row| {
            row.get("sent")
                .and_then(Value::as_u64)
                .is_some_and(|sent| sent >= minimum_sent)
        })
    })
}

fn evidence(client: &SharedClient, completed: [bool; 6]) -> [bool; 6] {
    let mut result = [false; 6];
    // An edit tag is written by the intercept pipeline; require a finished
    // flow with a response, rather than treating a held or refused flow as
    // a forwarded request.
    let mut after = None;
    if !completed[0] {
        while let Some((flows, next)) =
            flow_page(client, "tag:intercept-request-edited", after.as_deref())
        {
            result[0] = flows
                .iter()
                .any(|flow| flow.state == "complete" && flow.status.is_some());
            if result[0] || next.is_none() || next == after {
                break;
            }
            after = next;
        }
    }
    let mut after = None;
    if !completed[1] {
        while let Some((flows, next)) = flow_page(client, "tag:replay-edited", after.as_deref()) {
            for flow in flows {
                if flow.origin == "replay" && flow.parent.is_some() && flow.state == "complete" {
                    result[1] = true;
                    break;
                }
            }
            if result[1] || next.is_none() || next == after {
                break;
            }
            after = next;
        }
    }
    if !completed[3]
        && let Ok(reply) = client.call(&Call::new(
            "jobs.list",
            json!({"kind":"scan", "state":"completed", "limit":1}),
        ))
    {
        result[3] = job_did_work(&reply.value, 1);
    }
    if !completed[5]
        && let Ok(reply) = client.call(&Call::new(
            "findings.list",
            json!({"state":["all"], "ungrouped":true, "limit":1}),
        ))
    {
        let has_finding = reply
            .value
            .get("total")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0);
        let activity = reply.value.get("activity");
        result[5] = has_finding
            && activity
                .and_then(|a| a.get("shown"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && activity
                .and_then(|a| a.get("exported"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
    }
    for (index, kind, minimum_sent) in [(2, "authz-compare", 1), (4, "race", 2)] {
        if !completed[index]
            && let Ok(reply) = client.call(&Call::new(
                "jobs.list",
                json!({"kind":kind, "state":"completed", "limit":1}),
            ))
        {
            result[index] = job_did_work(&reply.value, minimum_sent);
        }
    }
    result
}

/// Poll in the background at most once per interval while enabled.
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let completed = {
        let mut state = app.tour.lock();
        if !state.enabled
            || state.polling
            || (state.done.iter().all(|done| *done) && !state.unsaved)
        {
            return Cmd::None;
        }
        let elapsed = state.elapsed.map(|elapsed| elapsed.saturating_add(dt));
        if elapsed.is_some_and(|elapsed| elapsed < state.every.unwrap_or(POLL_EVERY)) {
            state.elapsed = elapsed;
            return Cmd::None;
        }
        state.polling = true;
        state.elapsed = Some(Duration::ZERO);
        state.done
    };
    let handle = app.tour.clone();
    Cmd::task(move || {
        let found = evidence(&client, completed);
        handle.lock().inbox = Some(found);
        Msg::Action(REFRESHED)
    })
}

/// Apply the latest evidence and retain completed items across restarts.
pub fn refreshed(app: &mut App) -> Cmd<Msg> {
    let mut state = app.tour.lock();
    state.polling = false;
    if let Some(evidence) = state.inbox.take() {
        let before = state.done;
        for (done, seen) in state.done.iter_mut().zip(evidence) {
            *done |= seen;
        }
        state.unsaved |= state.done != before;
    }
    if state.unsaved
        && let Some(path) = &state.file
    {
        match save(path, state.done) {
            Ok(()) => state.unsaved = false,
            Err(error) => tracing::warn!(%error, "could not save tour progress"),
        }
    }
    Cmd::None
}

fn save(path: &std::path::Path, done: [bool; 6]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(&serde_json::to_vec(&done)?)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// `address` as it is drawn: escaped, and no longer than an address needs.
fn shown(address: &str) -> String {
    crate::render_backend::grid::escape(address, 200).0
}

#[cfg(test)]
mod tests {
    use super::job_did_work;
    use serde_json::json;

    #[test]
    fn completed_job_must_have_sent_real_requests() {
        assert!(!job_did_work(&json!({"jobs": [{"sent": 0}]}), 1));
        assert!(job_did_work(&json!({"jobs": [{"sent": 1}]}), 1));
        assert!(!job_did_work(&json!([{"sent": 1}]), 2));
        assert!(job_did_work(&json!([{"sent": 20}]), 2));
    }
}
