//! Proves a terminal backend is compiled into `teapot-tui`'s `ftui-runtime`.
//!
//! Without `ftui-runtime/native-backend`, `App::run` fails at run time with
//! "no terminal backend compiled", not at compile time. This test re-runs
//! itself as a child under `script(1)`, which gives the child a controlling
//! pty (the native backend opens `/dev/tty`), and checks that the app entered
//! the alternate screen, painted a frame and exited cleanly.

use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ftui_core::event::{Event, KeyCode};
use ftui_core::geometry::Rect;
use ftui_render::frame::Frame;
use ftui_runtime::{App, Cmd, Model, ScreenMode};
use ftui_widgets::Widget;
use ftui_widgets::paragraph::Paragraph;
use teapot_test_support::pipe::{DRAIN_BOUND, join_within};

/// Env var that tells the re-executed test binary to run the app.
const CHILD_ENV: &str = "TEAPOT_TUI_PTY_CHILD";
/// Env var that tells the re-executed test binary to run the capability-probe child.
const PROBE_CHILD_ENV: &str = "TEAPOT_TUI_PROBE_PTY_CHILD";
/// Text the child paints; the parent looks for it in the pty output.
const MARKER: &str = "teapot-pty-smoke";
/// Text painted only after a key recovered from the capability probe is handled.
const PROBE_KEY_MARKER: &str = "BUFFERED-PROBE-KEY-RECOVERED";
/// Hang guard for the interactive parent/child exchange.
const GUARD: Duration = Duration::from_secs(15);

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
    teapot_test_support::exit_with_parent();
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
    let out = teapot_test_support::command("script", "pty_child_runs_app")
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

#[derive(Default)]
struct ProbeKey {
    recovered: bool,
}

enum ProbeMsg {
    Event(Event),
}

impl From<Event> for ProbeMsg {
    fn from(event: Event) -> Self {
        Self::Event(event)
    }
}

impl Model for ProbeKey {
    type Message = ProbeMsg;

    fn init(&mut self) -> Cmd<Self::Message> {
        // A lost key must fail promptly instead of hanging the test process.
        Cmd::tick(Duration::from_secs(2))
    }

    fn update(&mut self, ProbeMsg::Event(event): Self::Message) -> Cmd<Self::Message> {
        match event {
            Event::Key(key) if key.code == KeyCode::Char('q') => {
                self.recovered = true;
                // Leave one render between observing the key and exiting so
                // the parent can prove the model acted on it.
                Cmd::tick(Duration::from_millis(50))
            }
            Event::Tick => Cmd::quit(),
            _ => Cmd::none(),
        }
    }

    fn view(&self, frame: &mut Frame) {
        let area = Rect::new(0, 0, frame.buffer.width(), frame.buffer.height());
        let text = if self.recovered {
            PROBE_KEY_MARKER
        } else {
            "waiting-for-probe-key"
        };
        Paragraph::new(text).render(area, frame);
    }
}

/// Child half: runs an app whose startup probes are answered by the parent.
#[test]
fn pty_probe_child_recovers_buffered_key() {
    if std::env::var_os(PROBE_CHILD_ENV).is_none() {
        return;
    }
    teapot_test_support::exit_with_parent();
    let result = App::new(ProbeKey::default())
        .screen_mode(ScreenMode::AltScreen)
        .run();
    assert!(result.is_ok(), "probe app failed to run: {result:?}");
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A key following a terminal capability reply in the same tty write reaches the model.
#[test]
fn a_key_buffered_after_a_capability_reply_is_acted_on() {
    const SYNC_QUERY: &[u8] = b"\x1b[?2026$p";
    const SYNC_REPLY_AND_KEY: &[u8] = b"\x1b[?2026;2$yq";
    const SYNC_ENABLE: &[u8] = b"\x1b[?2026h";

    let exe = std::env::current_exe().expect("test exe path");
    let inner = format!(
        "stty cols 80 rows 24; {} --exact pty_probe_child_recovers_buffered_key --nocapture --test-threads=1",
        exe.display()
    );
    let mut child = teapot_test_support::command("script", "pty_probe_child_recovers_buffered_key")
        .args(["-qec", &inner, "/dev/null"])
        .env(PROBE_CHILD_ENV, "1")
        // Pin a profile that starts with synchronized output disabled, then
        // explicitly enable live probing. Clear every inherited identity or
        // operator switch that could suppress the query or pre-answer it.
        .env("FTUI_TEST_PROFILE", "xterm-256color")
        .env("FTUI_CAPS_PROBE", "1")
        .env("TERM", "xterm-256color")
        .env_remove("FTUI_SYNC_OUTPUT")
        .env_remove("FTUI_SCROLL_REGION")
        .env_remove("COLORTERM")
        .env_remove("TERM_PROGRAM")
        .env_remove("LC_TERMINAL")
        .env_remove("TMUX")
        .env_remove("STY")
        .env_remove("ZELLIJ")
        .env_remove("ZELLIJ_PANE_ID")
        .env_remove("WEZTERM_UNIX_SOCKET")
        .env_remove("WEZTERM_PANE")
        .env_remove("WEZTERM_EXECUTABLE")
        .env_remove("KITTY_WINDOW_ID")
        .env_remove("WT_SESSION")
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
    let mut seen = Vec::new();
    let mut sent_probe = false;
    let mut recovered = false;
    while Instant::now() < deadline {
        if let Ok(chunk) = rx.recv_timeout(Duration::from_millis(100)) {
            seen.extend_from_slice(&chunk);
        }
        if !sent_probe && contains_bytes(&seen, SYNC_QUERY) {
            // This one write is the regression: BufReader used to return the
            // reply and silently discard the already-buffered trailing key.
            stdin
                .write_all(SYNC_REPLY_AND_KEY)
                .expect("write capability reply and key to the pty");
            stdin.flush().expect("flush reply and key");
            sent_probe = true;
        }
        if contains_bytes(&seen, PROBE_KEY_MARKER.as_bytes()) {
            recovered = true;
            break;
        }
        if child.try_wait().ok().flatten().is_some() {
            // The child is gone; the reader may not have sent its last
            // chunk yet. Wait for it before the last drain (bn-16vk).
            if let Some(reader) = reader.take() {
                join_within(reader, DRAIN_BOUND, "the pty reader");
            }
            while let Ok(chunk) = rx.try_recv() {
                seen.extend_from_slice(&chunk);
            }
            recovered = contains_bytes(&seen, PROBE_KEY_MARKER.as_bytes());
            break;
        }
    }
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    if let Some(reader) = reader {
        join_within(reader, DRAIN_BOUND, "the pty reader");
    }
    let output = String::from_utf8_lossy(&seen);
    assert!(sent_probe, "sync-output probe was not observed: {output:?}");
    assert!(
        contains_bytes(&seen, SYNC_ENABLE),
        "probe reply did not enable synchronized output: {output:?}"
    );
    assert!(recovered, "buffered key was not acted on: {output:?}");
}
