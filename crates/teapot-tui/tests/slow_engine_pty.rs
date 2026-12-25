//! bn-280fe: a TUI whose engine does not answer still draws every frame, whole.
//!
//! ftui 0.7.0's queue guardrail counts the tasks in flight. By its limits
//! (teapot had set 8 and 12, and left 16) it draws frames without borders,
//! titles and colours, and from the last one on it draws nothing. teapot's
//! tasks are reads that wait for the engine, so opening a few views on a slow
//! engine froze the screen until the engine answered.
//! `render_backend::program::run` puts the limits out of reach.
//!
//! The test re-runs itself under `script(1)` for a controlling pty, as
//! `backend_pty.rs` does. The child is the real app with a client that never
//! answers. The parent types the keys and reads the screen from a model of the
//! terminal.

use std::io::Write as _;
use std::process::Stdio;
use std::time::{Duration, Instant};

use ftui_render::terminal_model::TerminalModel;
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_test_support::pipe::{Chunk, ChunkReader, DRAIN_BOUND};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::render_backend::LogBuffer;
use teapot_tui::render_backend::program::run;

/// Env var that tells the re-executed test binary to run the app.
const CHILD_ENV: &str = "TEAPOT_TUI_SLOW_ENGINE_CHILD";
/// Hang guard for one key's screen.
const GUARD: Duration = Duration::from_secs(30);
const WIDTH: usize = 120;
const HEIGHT: usize = 40;

/// An engine that takes every call and answers none.
struct Silent;

impl CommandClient for Silent {
    fn invoke(
        &mut self,
        _: &Call,
        _: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        loop {
            std::thread::park();
        }
    }

    fn independent(&self) -> Option<Box<dyn CommandClient>> {
        Some(Box::new(Self))
    }
}

/// Child half: the app on the controlling terminal. A no-op in a normal run.
#[test]
fn pty_child_runs_the_app_on_a_silent_engine() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    let app = App::new(LogBuffer::default()).with_client(SharedClient::new(Silent));
    let result = run(app);
    assert!(result.is_ok(), "program failed to run: {result:?}");
}

fn screen(terminal: &TerminalModel) -> String {
    (0..HEIGHT)
        .filter_map(|y| terminal.row_text(y))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn views_opened_on_an_engine_that_does_not_answer_are_drawn_whole() {
    let exe = std::env::current_exe().expect("test exe path");
    let inner = format!(
        "stty cols {WIDTH} rows {HEIGHT}; {} --exact pty_child_runs_the_app_on_a_silent_engine --nocapture --test-threads=1",
        exe.display()
    );
    let mut child =
        teapot_test_support::command("script", "pty_child_runs_the_app_on_a_silent_engine")
            .args(["-qec", &inner, "/dev/null"])
            .env(CHILD_ENV, "1")
            .env("TERM", "xterm-256color")
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("script(1) is needed for the pty test");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let output = ChunkReader::spawn(child.stdout.take().expect("piped stdout"));
    let mut terminal = TerminalModel::new(WIDTH, HEIGHT);

    // The tasks in flight after each key: 7, 7, 8, 11, 12 (help is a panel:
    // its border and title are what a simplified frame leaves out), 17.
    let steps = [
        ("", "No flow selected"),
        ("2", "Reading the scripts"),
        ("3", "Reading the site map"),
        ("4", "Reading the sessions"),
        ("6", "Reading the leads"),
        ("?", "┌"),
        ("\x1b", "Reading the leads"),
        ("5", "Reading the findings"),
        ("?", "┌"),
    ];
    let mut stuck = None;
    'steps: for (key, shows) in steps {
        stdin.write_all(key.as_bytes()).expect("type a key");
        stdin.flush().expect("type a key");
        let deadline = Instant::now() + GUARD;
        // The help panel covers the view and has its own border; without it
        // none is on the screen.
        while !screen(&terminal).contains(shows)
            || (shows != "┌" && screen(&terminal).contains('┌'))
        {
            match output.recv_until(deadline) {
                Chunk::Data(bytes) => terminal.process(&bytes),
                end => {
                    stuck = Some(format!("after {key:?} no {shows:?} ({end:?})"));
                    break 'steps;
                }
            }
        }
    }
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    let _ = output.drain(DRAIN_BOUND);
    assert_eq!(stuck, None, "the screen:\n{}", screen(&terminal));
}
