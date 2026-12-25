//! Simulator tests of the backend: a confirm dialog opens, answers by key and
//! closes; no engine log line reaches the terminal.
//!
//! Also the source checks behind the facade: no `ftui_*` path outside
//! `src/render_backend/`, and nothing in the crate printing to the terminal.
//!
//! Owner: bn-12r.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use teapot_tui::app::Msg;
use teapot_tui::render_backend::{
    Cmd, Confirm, Event, Key, KeyCode, LogBuffer, Model, Surface, log_sink,
};

use crate::support;

// --- The facade: source checks -------------------------------------------

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Whether `line` names a path in an ftui crate: the facade crate or one of
/// the `<facade>_<name>` crates followed by `::` (in code or in a comment).
fn names_ftui_path(line: &str) -> bool {
    let crate_prefix = "ftui";
    let bytes = line.as_bytes();
    let mut from = 0;
    while let Some(i) = line[from..].find(crate_prefix).map(|i| i + from) {
        from = i + crate_prefix.len();
        let preceded = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if preceded {
            continue;
        }
        let mut j = from;
        if bytes.get(j) == Some(&b'_') {
            j += 1;
            while bytes
                .get(j)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                j += 1;
            }
        }
        if line[j..].starts_with("::") {
            return true;
        }
    }
    false
}

#[test]
fn the_ftui_path_matcher_finds_paths_and_only_paths() {
    // Built at run time so this file does not trip its own check.
    let f = "ftui";
    assert!(names_ftui_path(&format!("use {f}_core::event::Event;")));
    assert!(names_ftui_path(&format!("    let x = {f}::App::new();")));
    assert!(names_ftui_path(&format!("/// see `{f}_widgets::Tabs`")));
    assert!(!names_ftui_path(
        "//! Only `render_backend` may name an `ftui_*` path"
    ));
    assert!(!names_ftui_path("frankentui pinned at 0.7.0"));
    assert!(!names_ftui_path("myftui_core::x"));
}

#[test]
fn no_ftui_path_outside_render_backend() {
    let root = crate_dir();
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    let backend = root.join("src/render_backend");
    // bn-331's smoke test checks ftui's terminal backend itself.
    let pty_smoke = root.join("tests/backend_pty.rs");
    // bn-280fe: reads the pty's bytes through ftui's terminal model.
    let pty_screen = root.join("tests/slow_engine_pty.rs");
    assert!(files.len() > 50, "found only {} files", files.len());
    let mut found = Vec::new();
    for file in files {
        if file.starts_with(&backend) || file == pty_smoke || file == pty_screen {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("read source");
        for (n, line) in text.lines().enumerate() {
            if names_ftui_path(line) {
                found.push(format!("{}:{}: {line}", file.display(), n + 1));
            }
        }
    }
    assert!(
        found.is_empty(),
        "ftui paths outside render_backend (plan 10):\n{}",
        found.join("\n")
    );
}

/// bn-y6tby: a width is `display_cols`, never a character count. A line of
/// non-test code that counts characters says why on the line before it
/// (`// cap:`: a bound on what is held, not on columns). Nothing outside
/// `render_backend/cols.rs` asks the toolkit for a width itself, so there is
/// one measure.
#[test]
fn widths_are_display_cols_never_character_counts() {
    let root = crate_dir();
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let cols = root.join("src/render_backend/cols.rs");
    let count = ["chars()", ".count()"].concat();
    let width = ["display", "_width("].concat();
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read source");
        let mut previous = "";
        for (n, line) in text.lines().enumerate() {
            // Tests sit at the end of a file: they may count characters.
            if line.trim_start().starts_with("#[cfg(test)]") {
                break;
            }
            let code = line.trim_start();
            let comment = code.starts_with("//");
            let counts = code.contains(&count) && !comment && !previous.contains("// cap:");
            let measures = code.contains(&width) && !comment && file != cols;
            if counts || measures {
                found.push(format!("{}:{}: {line}", file.display(), n + 1));
            }
            previous = line;
        }
    }
    assert!(
        found.is_empty(),
        "a width measured by characters or by the toolkit, not display_cols:\n{}",
        found.join("\n")
    );
}

#[test]
fn only_the_tui_crate_depends_on_ftui() {
    let crates = crate_dir().join("..");
    for entry in std::fs::read_dir(&crates).expect("crates dir").flatten() {
        let manifest = entry.path().join("Cargo.toml");
        if entry.file_name() == "teapot-tui" || !manifest.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&manifest).expect("read manifest");
        assert!(
            !text.lines().any(|l| l.trim_start().starts_with("ftui")),
            "{} depends on ftui",
            manifest.display()
        );
    }
}

#[test]
fn nothing_in_the_tui_prints_to_the_terminal() {
    // The one-writer rule: only the render loop writes to the terminal.
    let banned = [
        "println!",
        "eprintln!",
        "print!(",
        "eprint!(",
        "dbg!(",
        "io::stdout",
        "io::stderr",
        "Cmd::Log",
        "Cmd::log",
    ];
    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    let mut found = Vec::new();
    // bn-1ti: the one deliberate exception, OSC 52 copy, writes a base64
    // sequence to the frame stream between frames (its module docs; tested
    // there and in `tests/sim/hex.rs`). Only `io::stdout` is allowed there.
    let clipboard = crate_dir().join("src/render_backend/clipboard.rs");
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read source");
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            if file == clipboard && line.trim() == "let out = io::stdout();" {
                continue;
            }
            if banned.iter().any(|b| line.contains(b)) {
                found.push(format!("{}:{}: {line}", file.display(), n + 1));
            }
        }
    }
    assert!(found.is_empty(), "terminal writes:\n{}", found.join("\n"));
}

// --- Confirm dialog --------------------------------------------------------

fn quit_question() -> Confirm<Msg> {
    Confirm::new("Quit", "Leave teapot?", Msg::Quit)
}

#[test]
fn a_confirm_dialog_opens_answers_no_by_key_and_closes() {
    let mut sim = support::app();
    sim.model_mut().confirm(quit_question());
    let open = support::small(&mut sim);
    assert!(open.contains("Leave teapot?"), "{open}");
    assert!(
        open.contains("[ Yes ]") && open.contains("[ No ]"),
        "{open}"
    );
    assert_eq!(sim.model().overlays().top(), Some("confirm"));

    sim.key(Key::char('n'));
    assert!(sim.is_running());
    assert!(sim.model().overlays().is_empty());
    let closed = support::small(&mut sim);
    assert!(!closed.contains("Leave teapot?"), "{closed}");
}

#[test]
fn a_confirm_dialog_answers_yes_by_key_and_keys_do_not_leak_below() {
    let mut sim = support::app();
    sim.model_mut().confirm(quit_question());
    // Ctrl-C quits the app, but not while a dialog has the keys.
    sim.key(Key::ctrl('c'));
    assert!(sim.is_running());
    assert_eq!(sim.model().overlays().depth(), 1);
    sim.key(Key::char('y'));
    assert!(!sim.is_running(), "yes delivers Msg::Quit");
}

#[test]
fn escape_and_enter_on_the_default_answer_no() {
    for key in [Key::new(KeyCode::Esc), Key::new(KeyCode::Enter)] {
        let mut sim = support::app();
        sim.model_mut().confirm(quit_question());
        sim.key(key);
        assert!(sim.is_running(), "{key:?}");
        assert!(sim.model().overlays().is_empty(), "{key:?}");
    }
    let mut sim = support::app();
    sim.model_mut().confirm(quit_question());
    sim.keys(&[Key::new(KeyCode::Right), Key::new(KeyCode::Enter)]);
    assert!(!sim.is_running(), "focus moved to yes");
}

#[test]
fn a_click_on_a_button_answers() {
    let mut sim = support::app();
    sim.model_mut().confirm(quit_question());
    let screen = support::large(&mut sim);
    let (x, y) = screen.find("[ No ]").expect("no button");
    sim.click(x + 2, y);
    assert!(sim.is_running());
    assert!(sim.model().overlays().is_empty());

    sim.model_mut().confirm(quit_question());
    let screen = support::large(&mut sim);
    let (x, y) = screen.find("[ Yes ]").expect("yes button");
    // A click beside the buttons does nothing.
    sim.click(x.saturating_sub(3), y);
    assert!(sim.is_running());
    sim.click(x + 1, y);
    assert!(!sim.is_running());
}

#[test]
fn the_confirm_dialog_snapshot() {
    let mut sim = support::app();
    sim.model_mut().confirm(
        Confirm::new(
            "Delete flows",
            "Delete 3 flows and their bodies?",
            Msg::Quit,
        )
        .labels("Delete", "Keep"),
    );
    let screen = support::small(&mut sim);
    // The default (Keep) is the focused, reversed button.
    let (x, y) = screen.find("[ Keep ]").expect("keep button");
    let style = screen.style_at(x, y).expect("style");
    assert!(
        style
            .attrs
            .contains(teapot_tui::render_backend::Attrs::REVERSE)
    );
    support::assert_snapshot("backend_confirm", &screen);
}

// --- One writer: engine logs never reach the terminal ----------------------

/// Tells the re-executed test binary to run the pty child.
const CHILD_ENV: &str = "TEAPOT_TUI_ONE_WRITER_CHILD";
/// Set (to anything) for the control run, where the engine logs to stderr.
const STDERR_ENV: &str = "TEAPOT_TUI_ONE_WRITER_STDERR";
/// In every log line; must never appear in the terminal output.
const MARKER: &str = "one-writer-probe";
/// Lines the "engine" thread logs while the program runs.
const LINES: usize = 5;

/// A program that, once running, logs from another thread (as the engine's
/// tasks do) and quits once every line reached the in-app buffer.
struct LogWhileRunning {
    buffer: LogBuffer,
    ticks: u32,
    started: bool,
}

enum ChildMsg {
    Event(Event),
}

impl From<Event> for ChildMsg {
    fn from(e: Event) -> Self {
        Self::Event(e)
    }
}

impl Model for LogWhileRunning {
    type Msg = ChildMsg;

    fn init(&mut self) -> Cmd<ChildMsg> {
        Cmd::Tick(Duration::from_millis(20))
    }

    fn update(&mut self, ChildMsg::Event(e): ChildMsg) -> Cmd<ChildMsg> {
        if e != Event::Tick {
            return Cmd::None;
        }
        self.ticks += 1;
        if !self.started {
            self.started = true;
            std::thread::spawn(|| {
                for i in 0..LINES {
                    tracing::info!(target: "teapot_engine::relay", connection = i, "{MARKER} closed");
                }
                tracing::warn!(target: "rustls::conn", "{MARKER} from a dependency");
            });
        }
        let seen = self
            .buffer
            .lines()
            .iter()
            .filter(|l| l.text.contains(MARKER))
            .count();
        // Hang guard: give up after 250 ticks; the child's asserts then fail.
        if (seen > LINES && self.ticks >= 3) || self.ticks > 250 {
            return Cmd::Quit;
        }
        Cmd::None
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        surface.print(
            0,
            0,
            "one-writer test",
            teapot_tui::render_backend::Style::new(),
        );
    }
}

/// Child half: routes the engine's real log subscriber through the TUI's log
/// sink and runs the program on the pty. A no-op in a normal run.
#[test]
fn pty_child_logs_while_running() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    let stderr = std::env::var_os(STDERR_ENV).is_some();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("logs/p.log");
    let clock: teapot_engine::clock::SharedClock =
        Arc::new(teapot_engine::clock::SystemClock::new());
    let (engine_log, handle) = teapot_engine::obs::log::build(
        path.clone(),
        &teapot_store::config::log::LogConfig::default(),
        teapot_engine::obs::log::LogOptions {
            level: None,
            stderr,
        },
        &clock,
    )
    .expect("engine log");
    let buffer = LogBuffer::default();
    log_sink::install(engine_log, &buffer).expect("install");
    let result = teapot_tui::render_backend::run(LogWhileRunning {
        buffer: buffer.clone(),
        ticks: 0,
        started: false,
    });
    assert!(result.is_ok(), "program failed: {result:?}");
    let in_buffer = buffer
        .lines()
        .iter()
        .filter(|l| l.text.contains(MARKER))
        .count();
    assert_eq!(in_buffer, LINES + 1, "every line reaches the in-app buffer");
    assert!(handle.flush(std::time::Duration::from_secs(60)));
    let file = std::fs::read_to_string(&path).expect("log file");
    assert_eq!(file.matches(MARKER).count(), LINES + 1, "and the log file");
}

/// Runs the child under `script(1)` (a real pty, which the native backend
/// needs) and returns its terminal output.
fn run_child_on_a_pty(stderr: bool) -> String {
    let exe = std::env::current_exe().expect("test exe path");
    let inner = format!(
        "stty cols 80 rows 24; {} --exact backend::pty_child_logs_while_running --nocapture --test-threads=1",
        exe.display()
    );
    let mut cmd = teapot_test_support::command("script", "backend::pty_child_logs_while_running");
    cmd.args(["-qec", &inner, "/dev/null"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null());
    if stderr {
        cmd.env(STDERR_ENV, "1");
    } else {
        cmd.env_remove(STDERR_ENV);
    }
    let out = cmd.output().expect("script(1) is needed for the pty test");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "child failed: {text}");
    assert!(
        text.contains("\x1b[?1049h"),
        "alt screen not entered: {text:?}"
    );
    assert!(
        text.contains("one-writer test"),
        "frame not painted: {text:?}"
    );
    text
}

#[test]
fn an_engine_log_line_never_reaches_the_terminal() {
    let text = run_child_on_a_pty(false);
    assert!(
        !text.contains(MARKER),
        "a log line reached the terminal: {text:?}"
    );
}

/// The control: with the engine's stderr writer on (what `proxy start` in the
/// foreground does, and what the TUI must never do), the same line does show
/// in the terminal, so the test above can see a leak.
#[test]
fn the_pty_test_sees_a_leak_when_the_engine_logs_to_stderr() {
    let text = run_child_on_a_pty(true);
    assert!(
        text.contains(MARKER),
        "control run shows no log line: {text:?}"
    );
}
