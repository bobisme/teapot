//! Shared fixtures for the simulator tests: the app in a simulator, the two
//! screen sizes every view is checked at, and text snapshots.
//!
//! Snapshots are plain text under `tests/snapshots/<name>.snap`. Run with
//! `BLESS=1` to write or update them, then review the diff.
//!
//! Owner: bn-12r.

#![allow(dead_code, reason = "shared fixtures: each test module uses a subset")]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::registry::{CommandError, Envelope, Exit, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::render_backend::{LogBuffer, Screen, Simulator};

/// The large screen (plan 10.1's layout).
pub const LARGE: (u16, u16) = (160, 48);

/// The small screen every view must still work at.
pub const SMALL: (u16, u16) = (80, 24);

/// A host and origin-specific fix that each exceed the editor's inner width.
pub const LONG_SCOPE_HOST: &str = "customer-onboarding-and-configuration-uploader.us-west-2.enterprise-regional-staging.example.test";

pub fn long_scope_refusal() -> CommandError {
    CommandError::refused(
        "out-of-scope",
        format!("{LONG_SCOPE_HOST} is in scope only for another scheme, port or path"),
    )
    .with_fix(CommandLine::with_classed(
        "teapot scope add https://{}:8443 --path '/v1/orders/*'",
        &[(ArgClass::Filter, &LONG_SCOPE_HOST)],
    ))
}

/// The app in a simulator, with its own log buffer.
#[must_use]
pub fn app() -> Simulator<App> {
    Simulator::new(App::new(LogBuffer::default()))
}

/// The app drawn at [`LARGE`].
pub fn large(sim: &mut Simulator<App>) -> Screen {
    sim.screen(LARGE.0, LARGE.1)
}

/// The app drawn at [`SMALL`].
pub fn small(sim: &mut Simulator<App>) -> Screen {
    sim.screen(SMALL.0, SMALL.1)
}

// bn-1vd: the fake command client (records commands, returns canned results).

/// A command client that records every call and answers from a queue
/// (an empty `done` envelope when the queue is empty).
#[derive(Debug, Clone, Default)]
pub struct FakeClient {
    calls: Arc<Mutex<Vec<Call>>>,
    replies: Arc<Mutex<VecDeque<Result<Envelope, CommandError>>>>,
}

impl FakeClient {
    /// A client with no canned replies.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues the answer to the next call.
    pub fn reply(&self, reply: Result<Envelope, CommandError>) {
        self.replies.lock().expect("lock").push_back(reply);
    }

    /// The calls so far, oldest first.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("lock").clone()
    }

    /// The app's handle to this client.
    #[must_use]
    pub fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }
}

impl CommandClient for FakeClient {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        // The hidden-noise count is not what a test queued a reply for.
        if let Some(count) = noise_count_reply(call) {
            return Ok(count);
        }
        self.replies
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| Ok(done()))
    }
}

/// The well-formed answer a stand-in engine gives the TUI's hidden-noise count
/// (`flows.list --count`): 0 flows. `None` for any other call. Stand-ins that
/// have no flows call this first, so the status line shows no count failure
/// (bn-2w4y); a test that wants a count or a refusal answers it itself.
#[must_use]
pub fn noise_count_reply(call: &Call) -> Option<Envelope> {
    let asks_noise = call.args["filter"]
        .as_array()
        .and_then(|f| f.first())
        .and_then(|f| f.as_str())
        .is_some_and(|f| f.starts_with("is:noise"));
    if call.command != "flows.list" || call.args["count"] != serde_json::json!(true) || !asks_noise
    {
        return None;
    }
    Some(Envelope {
        key: Cow::Borrowed("flows"),
        value: serde_json::json!({"matched": 0, "at_most": 0, "complete": true}),
        advice: Vec::new(),
        exit: Exit::Success,
    })
}

/// A successful, empty reply.
#[must_use]
pub fn done() -> Envelope {
    Envelope {
        key: Cow::Borrowed("done"),
        value: serde_json::json!({}),
        advice: Vec::new(),
        exit: Exit::Success,
    }
}

/// The app with `client` as its command client.
#[must_use]
pub fn app_with(client: &FakeClient) -> Simulator<App> {
    Simulator::new(App::new(LogBuffer::default()).with_client(client.handle()))
}

fn snapshot_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(format!("{name}.snap"))
}

/// Compares `screen`'s text with the snapshot `name`; with `BLESS=1`, writes
/// it instead.
///
/// # Panics
///
/// When the snapshot differs or does not exist (and `BLESS` is not set).
pub fn assert_snapshot(name: &str, screen: &Screen) {
    let path = snapshot_path(name);
    let actual = format!("{}\n", screen.text());
    if std::env::var_os("BLESS").is_some() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).expect("create the snapshot directory");
        }
        std::fs::write(&path, &actual).expect("write the snapshot");
        return;
    }
    let Ok(expected) = std::fs::read_to_string(&path) else {
        panic!(
            "no snapshot at {}; run with BLESS=1 to write it. Screen:\n{actual}",
            path.display()
        );
    };
    assert!(
        expected == actual,
        "snapshot {name} differs (BLESS=1 to update)\n--- expected\n{expected}\n--- actual\n{actual}"
    );
}

/// At 80 columns, a 76-column modal clears both two-cell gutters for every
/// row of its border and body, even when the view beneath contains text.
pub fn assert_narrow_modal_gutters(screen: &Screen, title: &str) {
    assert_eq!(screen.width(), 80);
    let top = (0..screen.height())
        .find(|&y| screen.row(y).contains(&format!("┌{title}")))
        .unwrap_or_else(|| panic!("missing modal {title}: {}", screen.text()));
    let bottom = (top..screen.height())
        .find(|&y| screen.row(y).contains('└'))
        .unwrap_or_else(|| panic!("missing bottom border: {}", screen.text()));
    for y in top..=bottom {
        let row = screen.row(y);
        let chars: Vec<_> = row.chars().collect();
        assert_eq!(
            (chars[0], chars[1], chars[78], chars[79]),
            (' ', ' ', ' ', ' '),
            "row {y}: {row}"
        );
        assert_eq!(
            chars[2],
            if y == top {
                '┌'
            } else if y == bottom {
                '└'
            } else {
                '│'
            },
            "row {y}: {row}"
        );
        assert_eq!(
            chars[77],
            if y == top {
                '┐'
            } else if y == bottom {
                '┘'
            } else {
                '│'
            },
            "row {y}: {row}"
        );
    }
}
