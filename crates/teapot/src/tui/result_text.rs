//! bn-zt85: the TUI's `:` line shows a command's result as the CLI prints
//! it at a terminal, in text without colour: the same layout from the
//! command's declaration, the same status summaries, a document escaped as
//! a block, then its `Next:` and other advice. An error is the CLI's
//! `Error:` line and its `Fix:`. The TUI keeps the JSON a key away.

use serde_json::Value;
use teapot_api::registry::{CommandError, Envelope};
use teapot_tui::overlays::result::TextRenderer;

use crate::format::{self, Format, Style};

/// The renderer the TUI's result overlay uses.
pub fn renderer() -> TextRenderer {
    TextRenderer::new(render)
}

const fn plain() -> Style {
    Style {
        format: Format::Text,
        color: false,
        quiet: false,
        raw: false,
        fields: Vec::new(),
        blocks: false,
        ascii: false,
        header: true,
        bool_words: &[],
        null_words: &[],
        rows_field: None,
        facts: false,
        omit_empty: false,
        fields_given: false,
        fold_long: false,
    }
}

/// `result` of `command` as `teapot <command>` prints it at a terminal
/// (without colour); the advice a document command prints on stderr comes
/// after the document, as a terminal shows them.
pub fn render(command: &str, result: &Result<Envelope, CommandError>) -> String {
    let mut style = plain();
    let envelope = match result {
        Err(error) => return format::text::error(error, &style),
        Ok(envelope) => envelope,
    };
    let info = teapot_tui::overlays::command_line::catalog().get(command);
    if let Some(info) = info {
        crate::apply_spec(&mut style, info.spec());
    }
    // At a terminal the CLI prints a status summary where it has one.
    let summary = format::status_summary(command, envelope);
    if summary.is_some() {
        style.fields.clear();
        style.fold_long = true;
    }
    let envelope = summary.as_ref().unwrap_or(envelope);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let document = info.and_then(|i| i.spec().document).filter(|field| {
        matches!(&envelope.value, Value::Object(map) if map.get(*field).is_some_and(Value::is_string))
    });
    let written = match document {
        Some(field) => format::write_document(&mut out, &mut err, envelope, field, &style, true),
        // A command not in the built-in catalog is a script's.
        None => format::write_result(&mut out, envelope, &style, info.is_none()),
    };
    if written.is_err() {
        return String::new();
    }
    out.extend(err);
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use teapot_api::registry::{Advice, AdviceLevel, Exit, ItemSink};
    use teapot_tui::app::App;
    use teapot_tui::app::client::{Call, CommandClient, SharedClient};
    use teapot_tui::render_backend::{Key, KeyCode, LogBuffer, Simulator};

    use super::*;

    /// A `requests send` reply as the engine gives it.
    fn sent() -> Envelope {
        Envelope {
            key: Cow::Borrowed("sent"),
            value: json!({
                "dry_run": false, "destination": "http://127.0.0.1:43210",
                "request": "POST /v1/orders HTTP/1.1\r\nHost: 127.0.0.1:43210\r\nContent-Type: application/json\r\n\r\n{\"items\":[{\"qty\":1}]}",
                "request_bytes": 96, "request_representation": "exact", "version": "HTTP/1.1",
                "flow": 42, "flow_ids": [42], "status": 200,
                "hops": [{"flow": 42, "destination": "http://127.0.0.1:43210",
                    "outcome": "complete", "state": "complete", "status": 200, "length": 31,
                    "sent_bytes": 96, "sent_bytes_known": true, "elapsed_ms": 4,
                    "location": null, "tags": []}],
                "would_refuse": null, "session": {"name": null, "source": "none"},
                "withheld": null, "csrf": null, "relogin": null, "session_text": "no session"
            }),
            advice: vec![Advice::next("teapot flows show 42")],
            exit: Exit::Success,
        }
    }

    #[derive(Clone)]
    struct Fake(Arc<Mutex<Option<Result<Envelope, CommandError>>>>);

    impl CommandClient for Fake {
        fn invoke(
            &mut self,
            _: &Call,
            _: &mut (dyn ItemSink + Send),
        ) -> Result<Envelope, CommandError> {
            self.0
                .lock()
                .expect("lock")
                .clone()
                .unwrap_or_else(|| Err(CommandError::system("none", "no reply")))
        }
    }

    fn sim(reply: Result<Envelope, CommandError>) -> Simulator<App> {
        let fake = Fake(Arc::new(Mutex::new(Some(reply))));
        let app = App::new(LogBuffer::default())
            .with_client(SharedClient::new(fake))
            .with_result_text(renderer());
        Simulator::new(app)
    }

    fn run_line(sim: &mut Simulator<App>, line: &str) {
        sim.key(Key::char(':'));
        for c in line.chars() {
            sim.key(Key::char(c));
        }
        sim.key(Key::new(KeyCode::Enter));
        // The reply arrives on a worker; the tick takes it in.
        for _ in 0..50 {
            if sim.model().overlays().top() == Some("result") {
                break;
            }
            sim.event(&teapot_tui::render_backend::Event::Tick);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(sim.model().overlays().top(), Some("result"));
    }

    #[test]
    fn requests_send_shows_the_cli_text_with_next_and_v_shows_the_json() {
        let cli = render("requests.send", &Ok(sent()));
        assert!(cli.contains("Next: teapot flows show 42"), "{cli}");
        let mut sim = sim(Ok(sent()));
        run_line(
            &mut sim,
            "requests send POST http://127.0.0.1:43210/v1/orders",
        );
        let screen = sim.screen(80, 24).text();
        for line in cli.lines() {
            let start: String = line.chars().take(60).collect();
            assert!(screen.contains(start.trim_end()), "{start}\n{screen}");
        }
        assert!(!screen.contains("\"flow\": 42"), "{screen}");
        assert!(!screen.contains("sent_bytes"), "{screen}");
        assert!(cli.lines().count() <= 10, "{cli}");
        assert!(screen.contains("v JSON"), "{screen}");
        assert!(screen.contains("Enter :flows show 42"), "{screen}");
        sim.key(Key::char('v'));
        let json = sim.screen(80, 24).text();
        assert!(json.contains("\"flow\": 42"), "{json}");
        assert!(json.contains("v text"), "{json}");
        sim.key(Key::char('v'));
        assert!(
            sim.screen(80, 24)
                .text()
                .contains("Next: teapot flows show 42")
        );
        // Enter opens the next command on the line, as before.
        sim.key(Key::new(KeyCode::Enter));
        assert_eq!(sim.model().overlays().top(), Some("command"));
    }

    /// bn-2c6hk: the `:` line shows a status summary in 80 columns, whatever
    /// a fact holds, as the CLI does (one renderer, one width rule).
    #[test]
    fn a_status_summary_fits_80_columns_in_the_tui() {
        let found =
            crate::format::width_tests::problems("tui ", |command, env| render(command, &Ok(env)));
        assert!(found.is_empty(), "{}", found.join("\n"));
    }

    #[test]
    fn an_error_shows_the_cli_error_and_fix() {
        let error = CommandError::usage("window-closed", "example.test is outside the window")
            .with_fix("teapot scope add example.test");
        let cli = render("requests.send", &Err(error.clone()));
        assert_eq!(
            cli,
            "Error: example.test is outside the window (window-closed)\nFix: teapot scope add example.test\n"
        );
        let mut sim = sim(Err(error));
        run_line(&mut sim, "requests send GET http://example.test/");
        let screen = sim.screen(80, 24).text();
        assert!(
            screen.contains("Error: example.test is outside the window (window-closed)"),
            "{screen}"
        );
        assert!(
            screen.contains("Fix: teapot scope add example.test"),
            "{screen}"
        );
        assert!(screen.contains("Enter :scope add example.test"), "{screen}");
        sim.key(Key::char('v'));
        assert!(sim.screen(80, 24).text().contains("failed: example.test"));
    }

    #[test]
    fn a_warning_advice_is_printed_as_the_cli_prints_it() {
        let mut env = sent();
        env.advice.push(Advice::new(
            AdviceLevel::Warn,
            "slow",
            "the answer took long",
        ));
        let cli = render("requests.send", &Ok(env));
        assert!(cli.contains("Warn: the answer took long"), "{cli}");
    }
}
