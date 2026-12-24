//! bn-2t1km: the engine's log is written by a thread of its own, so what an
//! engine has just logged may not be in the file yet.

use std::time::{Duration, Instant};

use serde_json::Value;

/// Hang guard only.
const GUARD: Duration = Duration::from_secs(60);

/// Waits until a running engine has written every line it logged before this.
/// `status` is what `proxy status --json` prints. An engine that has ended has
/// written its lines before it let the project go.
pub fn settled(mut status: impl FnMut() -> Value) {
    let began = Instant::now();
    loop {
        let value = status();
        let proxy = &value["proxy"];
        if proxy["running"] != true {
            return;
        }
        let queued = &proxy["health"]["log"]["file"]["queued_lines"];
        let queued = queued.as_u64().unwrap_or_else(|| panic!("{value:#}"));
        if queued == 0 {
            return;
        }
        assert!(began.elapsed() < GUARD, "{queued} lines still wait");
        std::thread::sleep(Duration::from_millis(10));
    }
}
