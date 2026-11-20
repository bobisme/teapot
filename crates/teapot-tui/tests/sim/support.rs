//! Shared fixtures for the simulator tests: the app in a simulator, the two
//! screen sizes every view is checked at, and text snapshots.
//!
//! Snapshots are plain text under `tests/snapshots/<name>.snap`. Run with
//! `BLESS=1` to write or update them, then review the diff.
//!
//! Owner: bn-12r.

#![allow(dead_code, reason = "shared fixtures: each test module uses a subset")]

use std::path::PathBuf;

use teapot_tui::app::App;
use teapot_tui::render_backend::{LogBuffer, Screen, Simulator};

/// The large screen (plan 10.1's layout).
pub const LARGE: (u16, u16) = (160, 48);

/// The small screen every view must still work at.
pub const SMALL: (u16, u16) = (80, 24);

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
