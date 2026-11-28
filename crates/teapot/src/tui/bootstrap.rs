//! The visible startup screen, including errors from the detached launcher.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use teapot_api::registry::CommandError;
use teapot_core::dirs::Env;
use teapot_store::project::ProjectDir;
use teapot_tui::app::quit::QuitHandle;
use teapot_tui::render_backend::{
    self, Cmd, Event, KeyCode, Line, Model, Role, Span, Surface, Wrap,
};

use super::detached::{self, Reached};

type ResultSlot = Arc<Mutex<Option<Result<Reached, CommandError>>>>;

struct Bootstrap {
    request: Option<(ProjectDir, Env, Option<bool>, Option<PathBuf>)>,
    result: ResultSlot,
    error: Option<CommandError>,
    signals: QuitHandle,
}

enum Message {
    Event(Event),
    Finished,
}

impl From<Event> for Message {
    fn from(event: Event) -> Self {
        Self::Event(event)
    }
}

impl Model for Bootstrap {
    type Msg = Message;

    fn init(&mut self) -> Cmd<Message> {
        Cmd::Tick(Duration::from_millis(33))
    }

    fn update(&mut self, message: Message) -> Cmd<Message> {
        match message {
            Message::Event(Event::Tick) => {
                if let Some((dir, env, enforce, pass)) = self.request.take() {
                    let result = Arc::clone(&self.result);
                    let signals = self.signals.clone();
                    return Cmd::task(move || {
                        let mut reached =
                            detached::reach(&dir, &env, enforce, pass.as_deref(), || {
                                signals.terminated()
                            });
                        if signals.lost()
                            && !signals.terminated()
                            && let Ok(engine) = &mut reached
                        {
                            engine.cleanup = false;
                        }
                        *result.lock().unwrap_or_else(PoisonError::into_inner) = Some(reached);
                        Message::Finished
                    });
                }
                if self.error.is_some() && (self.signals.lost() || self.signals.terminated()) {
                    return Cmd::Quit;
                }
            }
            Message::Finished => {
                let slot = self.result.lock().unwrap_or_else(PoisonError::into_inner);
                match slot.as_ref() {
                    Some(Ok(_)) => return Cmd::Quit,
                    Some(Err(error)) => self.error = Some(error.clone()),
                    None => {}
                }
                drop(slot);
                if self.signals.lost() || self.signals.terminated() {
                    return Cmd::Quit;
                }
            }
            Message::Event(Event::Key(key)) if self.error.is_some() => {
                if key.typed() == Some('q')
                    || key.code == KeyCode::Enter
                    || key.code == KeyCode::Esc
                {
                    return Cmd::Quit;
                }
            }
            Message::Event(_) => {}
        }
        Cmd::None
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        let area = surface.area().inset(1);
        let mut lines = vec![Line::from_spans([Span::role("teapot", Role::Header)])];
        if let Some(error) = &self.error {
            lines.push(Line::from_spans([Span::role(
                "Engine startup failed",
                Role::Warning,
            )]));
            lines.push(Line::from_spans([Span::role(error.message(), Role::Text)]));
            if let Some(fix) = error.fix() {
                lines.push(Line::from_spans([Span::role(
                    format!("Fix: {fix}"),
                    Role::Text,
                )]));
            }
            for advice in error.advice() {
                lines.push(Line::from_spans([Span::role(
                    advice.message.as_str(),
                    Role::Text,
                )]));
            }
            lines.push(Line::from_spans([Span::role(
                "Press q, Enter or Escape to exit",
                Role::Muted,
            )]));
        } else {
            lines.push(Line::from_spans([Span::role(
                "Starting or connecting to the engine…",
                Role::Text,
            )]));
        }
        surface.text(area, &lines, Wrap::Char);
    }
}

pub(super) fn run(
    dir: ProjectDir,
    env: Env,
    enforce: Option<bool>,
    pass: Option<PathBuf>,
    signals: QuitHandle,
) -> Result<Reached, CommandError> {
    let result = Arc::new(Mutex::new(None));
    let model = Bootstrap {
        request: Some((dir, env, enforce, pass)),
        result: Arc::clone(&result),
        error: None,
        signals,
    };
    render_backend::run(model)
        .map_err(|error| CommandError::system("terminal", error.to_string()))?;
    let outcome = result.lock().unwrap_or_else(PoisonError::into_inner).take();
    outcome.unwrap_or_else(|| {
        Err(CommandError::system(
            "engine-start-failed",
            "startup ended before the engine answered",
        ))
    })
}
