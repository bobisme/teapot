//! Opt-in release measurements for the PTY witness in `notes/m6-paint-measure.py`.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime};

use serde_json::{Value, json};

#[derive(Debug)]
pub(super) struct Trace {
    file: File,
    stream: u64,
    certified: bool,
}

impl Trace {
    pub(super) fn open(certified: bool) -> Option<Self> {
        static NEXT_STREAM: AtomicU64 = AtomicU64::new(1);
        let path = std::env::var_os("TEAPOT_DEBUG_BRIDGE_TRACE")?;
        let path = Path::new(&path);
        if path.metadata().is_ok_and(|meta| !meta.is_file()) {
            return None;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        Some(Self {
            file,
            stream: NEXT_STREAM.fetch_add(1, Ordering::Relaxed),
            certified,
        })
    }

    pub(super) fn event(&self, stage: &str, data: impl FnOnce() -> Value) {
        let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) else {
            return;
        };
        let mut line = json!({
            "ns": u64::try_from(now.as_nanos()).unwrap_or(u64::MAX),
            "stream": self.stream,
            "certified": self.certified,
            "stage": stage,
            "data": data(),
        })
        .to_string();
        line.push('\n');
        let _ = (&self.file).write_all(line.as_bytes());
    }
}

pub(super) fn elapsed_us(started: Option<Instant>) -> u64 {
    started.map_or(0, |start| {
        u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
    })
}
