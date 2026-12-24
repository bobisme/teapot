//! bn-2f2m (bn-1gbx): a `t.log` line with escape and control characters,
//! through the engine's own `t.log` (`teapot_engine::lua::access::LogAccess`)
//! and the engine's log subscriber routed through the TUI's log sink, as
//! the TUI process wires them (`log_sink::install`): the log view draws it
//! escaped and cut, and the log file holds the same escaped text.

use std::sync::Arc;

use teapot_engine::lua::access::{LOG_SHOWN, LOG_TARGET, LogAccess};
use teapot_lua::access::{LogLevel, ScriptLog as _};
use teapot_tui::overlays::log_view::LogView;
use teapot_tui::render_backend::log_sink::{self, LogBuffer};

#[test]
fn a_t_log_line_with_control_characters_is_drawn_escaped_and_cut_in_the_log_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("logs/p.log");
    let clock: teapot_engine::clock::SharedClock =
        Arc::new(teapot_engine::clock::SystemClock::new());
    let (engine_log, handle) = teapot_engine::obs::log::build(
        path.clone(),
        &teapot_store::config::log::LogConfig::default(),
        teapot_engine::obs::log::LogOptions {
            level: None,
            stderr: false,
        },
        &clock,
    )
    .expect("engine log");
    let buffer = LogBuffer::default();
    let subscriber = log_sink::route(engine_log, &buffer);
    let mut hostile =
        b"start \x1b[2J\x1b]0;owned\x07 cr\r lf\n nul\0 del\x7f bidi\xe2\x80\xae bad\xff ".to_vec();
    hostile.extend(std::iter::repeat_n(b'x', 4 * LOG_SHOWN));
    tracing::subscriber::with_default(subscriber, || {
        LogAccess::default().log("evil\x1bname", LogLevel::Warn, &hostile);
    });
    let lines: Vec<_> = buffer
        .lines()
        .into_iter()
        .filter(|l| l.target == LOG_TARGET)
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let drawn = LogView::render_line(&lines[0]);
    assert!(drawn.starts_with("warn"), "{drawn}");
    assert!(
        drawn.contains(r"start \x1b[2J\x1b]0;owned\x07 cr\x0d lf\x0a nul\x00"),
        "shown escaped: {drawn}"
    );
    for c in drawn.chars() {
        assert!(
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'),
            "{c:?} in {drawn:?}"
        );
    }
    assert!(
        drawn.len() < 4 * LOG_SHOWN + 256,
        "cut: {} bytes",
        drawn.len()
    );
    assert!(handle.flush(std::time::Duration::from_secs(60)));
    let file = std::fs::read_to_string(&path).expect("log file");
    assert!(file.contains("start "), "{file}");
    assert!(
        !file.contains('\u{1b}') && !file.contains('\u{7}'),
        "{file:?}"
    );
}
