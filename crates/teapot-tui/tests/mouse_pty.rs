//! Mouse input injected on a real pty reaches `update` with the hit region
//! filled in. Closes spike 2's gap ("mouse input through the pty was not
//! measured").
//!
//! The test re-runs itself as a child under `script(1)` (as `backend_pty.rs`
//! does), keeps `script`'s stdin open and writes SGR mouse reports to it: a
//! left press and release on the cell of the third row, then a wheel notch
//! over the second. The child draws what it received; the parent reads it
//! from the pty output (the renderer repaints only changed cells, so the test
//! looks for the tail of the status line, not all of it).
//!
//! Owner: bn-2ws.

use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use teapot_test_support::pipe::{DRAIN_BOUND, join_within};
use teapot_tui::render_backend::hit::{Wheel, wheel_over};
use teapot_tui::render_backend::{
    Cmd, Event, Model, MouseButton, MouseKind, Rect, Style, Surface, run,
};

const CHILD_ENV: &str = "TEAPOT_TUI_MOUSE_PTY_CHILD";
const ROW: &str = "pty.row";
/// Hang guard for the whole exchange (not a performance bound).
const GUARD: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Probe {
    picked: Option<usize>,
    wheeled: Option<usize>,
    started: Option<Instant>,
}

enum Msg {
    Event(Event),
}

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        Self::Event(e)
    }
}

impl Model for Probe {
    type Msg = Msg;

    fn init(&mut self) -> Cmd<Msg> {
        Cmd::Tick(Duration::from_millis(100))
    }

    fn update(&mut self, Msg::Event(e): Msg) -> Cmd<Msg> {
        let started = *self.started.get_or_insert_with(Instant::now);
        match e {
            Event::Mouse(m) => {
                if m.kind == MouseKind::Down(MouseButton::Left)
                    && let Some(h) = m.hit
                    && h.target == ROW
                {
                    self.picked = Some(h.index);
                }
                if wheel_over(&m, ROW) == Some(Wheel::Down) {
                    self.wheeled = m.hit.map(|h| h.index);
                }
            }
            // The parent cannot send "done"; the child leaves once it has
            // seen both reports, or after the guard.
            Event::Tick if self.picked.is_some() && self.wheeled.is_some() => {
                return Cmd::Quit;
            }
            Event::Tick if started.elapsed() > GUARD => return Cmd::Quit,
            _ => {}
        }
        Cmd::None
    }

    fn view(&self, s: &mut Surface<'_, '_>) {
        s.print(0, 0, "mouse-pty-ready", Style::default());
        for i in 0..5u16 {
            let y = i + 1;
            s.print(0, y, &format!("row {i}"), Style::default());
            s.record_hit(Rect::new(0, y, 20, 1), ROW, usize::from(i));
        }
        let text = format!("picked={:?} wheeled={:?}", self.picked, self.wheeled);
        s.print(0, 8, &text, Style::default());
    }
}

/// Child half: runs the probe on the controlling terminal. A no-op normally.
#[test]
fn mouse_pty_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    teapot_test_support::exit_with_parent();
    run(Probe::default()).expect("the probe runs on the pty");
}

/// Parent half.
#[test]
fn mouse_reports_on_a_pty_reach_update_with_the_region() {
    let exe = std::env::current_exe().expect("test exe path");
    let inner = format!(
        "stty cols 80 rows 24; {} --exact mouse_pty_child --nocapture --test-threads=1",
        exe.display()
    );
    let mut child = teapot_test_support::command("script", "mouse_pty_child")
        .args(["-qec", &inner, "/dev/null"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("script(1) is needed for the pty test");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let mut reader = Some(std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    }));

    let deadline = Instant::now() + GUARD;
    let mut seen = String::new();
    let mut sent = false;
    let mut result = Err("no output");
    while Instant::now() < deadline {
        if let Ok(chunk) = rx.recv_timeout(Duration::from_millis(100)) {
            seen.push_str(&String::from_utf8_lossy(&chunk));
        }
        if !sent && seen.contains("mouse-pty-ready") {
            // SGR reports are 1-based: column 3, row 4 is cell (2, 3), the
            // row labelled "row 2". Press, release, then a wheel notch down
            // (button 65) over row 1 (cell (2, 2)).
            let bytes = b"\x1b[<0;3;4M\x1b[<0;3;4m\x1b[<65;3;3M";
            stdin.write_all(bytes).expect("write to the pty");
            stdin.flush().expect("flush");
            sent = true;
        }
        if seen.contains("Some(2) wheeled=Some(1)") {
            result = Ok(());
            break;
        }
        if sent && child.try_wait().ok().flatten().is_some() {
            // The child is gone; the reader may not have sent its last
            // chunk yet. Wait for it before the last drain (bn-16vk).
            if let Some(reader) = reader.take() {
                join_within(reader, DRAIN_BOUND, "the pty reader");
            }
            while let Ok(chunk) = rx.try_recv() {
                seen.push_str(&String::from_utf8_lossy(&chunk));
            }
            result = if seen.contains("Some(2) wheeled=Some(1)") {
                Ok(())
            } else {
                Err("child exited without the expected state")
            };
            break;
        }
    }
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    if let Some(reader) = reader {
        join_within(reader, DRAIN_BOUND, "the pty reader");
    }
    assert!(result.is_ok(), "{result:?}; pty output: {seen:?}");
}
