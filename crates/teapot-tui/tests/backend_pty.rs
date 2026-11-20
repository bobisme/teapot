//! Proves a terminal backend is compiled into `teapot-tui`'s `ftui-runtime`.
//!
//! Without `ftui-runtime/native-backend`, `App::run` fails at run time with
//! "no terminal backend compiled", not at compile time. This test re-runs
//! itself as a child under `script(1)`, which gives the child a controlling
//! pty (the native backend opens `/dev/tty`), and checks that the app entered
//! the alternate screen, painted a frame and exited cleanly.

use std::process::{Command, Stdio};
use std::time::Duration;

use ftui_core::event::Event;
use ftui_core::geometry::Rect;
use ftui_render::frame::Frame;
use ftui_runtime::{App, Cmd, Model, ScreenMode};
use ftui_widgets::Widget;
use ftui_widgets::paragraph::Paragraph;

/// Env var that tells the re-executed test binary to run the app.
const CHILD_ENV: &str = "TEAPOT_TUI_PTY_CHILD";
/// Text the child paints; the parent looks for it in the pty output.
const MARKER: &str = "teapot-pty-smoke";

struct Smoke;

enum Msg {
    Tick,
    Other,
}

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        match e {
            Event::Tick => Self::Tick,
            _ => Self::Other,
        }
    }
}

impl Model for Smoke {
    type Message = Msg;

    fn init(&mut self) -> Cmd<Msg> {
        Cmd::tick(Duration::from_millis(300))
    }

    fn update(&mut self, msg: Msg) -> Cmd<Msg> {
        match msg {
            Msg::Tick => Cmd::quit(),
            Msg::Other => Cmd::none(),
        }
    }

    fn view(&self, frame: &mut Frame) {
        let area = Rect::new(0, 0, frame.buffer.width(), frame.buffer.height());
        Paragraph::new(MARKER).render(area, frame);
    }
}

/// Child half: runs the app on the controlling terminal. A no-op in a normal run.
#[test]
fn pty_child_runs_app() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let result = App::new(Smoke).screen_mode(ScreenMode::AltScreen).run();
    assert!(result.is_ok(), "app failed to run: {result:?}");
}

/// Parent half: a real pty shows the app starting, painting and exiting.
#[test]
fn app_starts_on_a_pty() {
    let exe = std::env::current_exe().expect("test exe path");
    let inner = format!(
        "stty cols 80 rows 24; {} --exact pty_child_runs_app --nocapture --test-threads=1",
        exe.display()
    );
    let out = Command::new("script")
        .args(["-qec", &inner, "/dev/null"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null())
        .output()
        .expect("script(1) is needed for the pty test");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {text}");
    assert!(!text.contains("no terminal backend"), "no backend: {text}");
    assert!(
        text.contains("\x1b[?1049h"),
        "alt screen not entered: {text:?}"
    );
    assert!(text.contains(MARKER), "frame not painted: {text:?}");
}
