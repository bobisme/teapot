//! bn-38jm1: a TUI whose frames take longer than ftui's 16 ms budget keeps
//! drawing what it shows.
//!
//! With its defaults, ftui 0.7.0 sheds slow frames two ways. It does not
//! present a frame whose drawing took longer than the 16 ms budget, so a
//! screen that slow never changes. And its conformal frame-time gate learns
//! 20 frame times, then degrades one level on every frame it predicts over
//! budget, past the budget controller's floor: Skeleton (a blank screen), then
//! `SkipFrame`. A skipped frame adds no sample, so the screen stays blank while
//! the model goes on. On a slow CI runner the remote TUI went blank after its
//! first ~120 flows and never drew the rest (`m6_5_remote`
//! `a_tui_attach_under_debug3_logs_to_pipes_only`).
//! `render_backend::program::run` sets a budget no frame reaches and turns the
//! gate off.
//!
//! The test re-runs itself under `script(1)` for a controlling pty, as
//! `backend_pty.rs` does. Each frame of the child takes 30 ms; after 60 of
//! them it draws a marker, which must reach the terminal.

use std::process::Stdio;
use std::time::{Duration, Instant};

use teapot_test_support::pipe::{Chunk, ChunkReader, DRAIN_BOUND};
use teapot_tui::render_backend::event::Event;
use teapot_tui::render_backend::program::{Cmd, Model, run};
use teapot_tui::render_backend::style::Style;
use teapot_tui::render_backend::surface::Surface;

/// Env var that tells the re-executed test binary to run the slow program.
const CHILD_ENV: &str = "TEAPOT_TUI_SLOW_FRAMES_CHILD";
/// Drawn from frame [`LATE`] on; the parent looks for it.
const MARKER: &str = "LATE-FRAME-PAINTED";
/// Frames before the marker: well past the gate's 20 samples.
const LATE: u32 = 60;
/// How long each frame's drawing takes: over the 16 ms budget.
const FRAME: Duration = Duration::from_millis(30);
/// Hang guard: the child runs about 70 frames of 30 ms plus 20 ms ticks
/// (under 4 s here); a slow runner gets many times that.
const GUARD: Duration = Duration::from_secs(60);

#[derive(Default)]
struct SlowFrames {
    ticks: u32,
}

struct Msg(Event);

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        Self(e)
    }
}

impl Model for SlowFrames {
    type Msg = Msg;

    fn init(&mut self) -> Cmd<Msg> {
        Cmd::Tick(Duration::from_millis(20))
    }

    fn update(&mut self, Msg(event): Msg) -> Cmd<Msg> {
        if matches!(event, Event::Tick) {
            self.ticks += 1;
            // A few frames after the marker, so it is presented before quit.
            if self.ticks >= LATE + 10 {
                return Cmd::Quit;
            }
        }
        Cmd::None
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        std::thread::sleep(FRAME);
        let text = if self.ticks >= LATE {
            MARKER.to_owned()
        } else {
            format!("frame {}", self.ticks)
        };
        surface.print(0, 0, &text, Style::default());
    }
}

/// Child half: runs the slow program on the controlling terminal. A no-op in
/// a normal run.
#[test]
fn pty_child_runs_slow_frames() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    let result = run(SlowFrames::default());
    assert!(result.is_ok(), "program failed to run: {result:?}");
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Parent half: frames over budget still reach the terminal, the 60th and
/// later included.
#[test]
fn frames_over_the_budget_are_still_drawn() {
    let exe = std::env::current_exe().expect("test exe path");
    let inner = format!(
        "stty cols 80 rows 24; {} --exact pty_child_runs_slow_frames --nocapture --test-threads=1",
        exe.display()
    );
    let mut child = teapot_test_support::command("script", "pty_child_runs_slow_frames")
        .args(["-qec", &inner, "/dev/null"])
        .env(CHILD_ENV, "1")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("script(1) is needed for the pty test");
    let stdin = child.stdin.take().expect("piped stdin");
    let output = ChunkReader::spawn(child.stdout.take().expect("piped stdout"));

    let deadline = Instant::now() + GUARD;
    let mut seen = Vec::new();
    let mut ended = false;
    loop {
        match output.recv_until(deadline) {
            Chunk::Data(chunk) => seen.extend_from_slice(&chunk),
            // The child is gone and the reader took every byte it wrote
            // (bn-16vk).
            Chunk::Eof => {
                ended = true;
                break;
            }
            // A deadline, or a child that wrote past the reader's budget: the
            // asserts below fail with what was seen.
            Chunk::TimedOut | Chunk::Overflow => break,
        }
        if contains_bytes(&seen, MARKER.as_bytes()) {
            break;
        }
    }
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    let _ = output.drain(DRAIN_BOUND);
    let text = String::from_utf8_lossy(&seen);
    let tail = &text[text.floor_char_boundary(text.len().saturating_sub(3000))..];
    assert!(
        contains_bytes(&seen, MARKER.as_bytes()),
        "frame {LATE} was never drawn (child ended: {ended}); the last output: {tail:?}"
    );
}
