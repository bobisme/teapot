//! The scan dialog: `a` on a flow in the Flows view (bn-294t, plan 4).
//!
//! It asks what the scan of one flow's endpoint is: the profile, the point
//! classes and the methods (`p`, `t`, `m` change them), and shows what that
//! would cost before anything is sent. The estimate is a real `scan start
//! --dry-run` of the same arguments, read on a worker each time a choice
//! changes (a read that a newer choice replaced is dropped); it sends
//! nothing. Enter asks for the scan only once an estimate is shown. The
//! registry asks for the person's yes for every scan that sends (level 2),
//! so a second question follows Enter; with `--methods all` it says that
//! requests that change state are repeated. Nothing but a dry run leaves
//! before that yes. Esc cancels.
//!
//! What is drawn of the flow and of the engine's words (a host, a path, a
//! refusal, a reason) is escaped and cut.
//!
//! Owner: bn-294t.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use teapot_api::commands::scan::ScanReport;
use teapot_api::registry::{CommandError, Confirmation, Envelope, WILL_DO, reason};

use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::grid::fit;
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, MouseButton, MouseKind, Rect, Role, Span, Style,
    Surface,
};

/// The dialog's name on the modal stack.
pub const NAME: &str = "scan.dialog";

/// Starts the scan dialog on the selected flow.
pub const OPEN: &str = "scan.open";
/// A choice changed: read the estimate again.
pub const ESTIMATE: &str = "scan.estimate";
/// A worker left an estimate or a start's answer.
pub const ARRIVED: &str = "scan.arrived";
/// Enter: ask the engine for the scan.
pub const START: &str = "scan.start";

/// The profiles, in the order `p` goes through them. The first is the
/// project's own default (`[scan] profile`).
const PROFILES: [Option<&str>; 4] = [None, Some("quick"), Some("standard"), Some("thorough")];

/// The point classes, in the order `t` goes through them. The first is the
/// profile's own.
const POINTS: [Option<&str>; 8] = [
    None,
    Some("query,body,path"),
    Some("query"),
    Some("body"),
    Some("path"),
    Some("cookie"),
    Some("header"),
    Some("query,body,path,cookie,header,ambient"),
];

/// What the estimate row says.
#[derive(Debug, Clone)]
enum Estimate {
    /// Asked, not answered.
    Loading,
    /// The dry run's plan.
    Ready(Box<ScanReport>),
    /// The dry run was refused.
    Refused(String),
}

#[derive(Debug, Default)]
struct State {
    flow: u64,
    /// `GET /path` and the host, as the flow list shows them.
    what: String,
    profile: usize,
    points: usize,
    all_methods: bool,
    estimate: Option<Estimate>,
    /// Counts the reads, so a replaced one is dropped.
    generation: u64,
    /// The estimates that arrived: `(generation, answer)`.
    arrived: Vec<(u64, Result<Value, String>)>,
    /// The scan the engine answered for (the call, the answer).
    started: Vec<Started>,
    problem: Option<String>,
}

impl State {
    fn args(&self, dry_run: bool) -> Value {
        let mut args = json!({"target": self.flow.to_string(), "dry_run": dry_run});
        if let Some(profile) = PROFILES[self.profile] {
            args["profile"] = json!(profile);
        }
        if let Some(points) = POINTS[self.points] {
            args["points"] = json!(points);
        }
        if self.all_methods {
            args["methods"] = json!("all");
        }
        args
    }
}

/// The dialog's state, shared with the workers it starts. Cloning gives
/// another handle to the same state.
#[derive(Debug, Clone, Default)]
pub struct ScanHandle(Arc<Mutex<State>>);

impl ScanHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The arguments of the scan the dialog would start (a test reads
    /// them).
    #[must_use]
    pub fn args(&self) -> Value {
        self.lock().args(false)
    }
}

/// `a`: the scan dialog on the selected flow.
pub fn open(app: &mut App) -> Cmd<Msg> {
    let Some(row) = app.selected_row() else {
        app.show_result(Role::Muted, "scan: select a flow first");
        return Cmd::None;
    };
    {
        let mut s = app.scan_dialog.lock();
        *s = State {
            flow: row.id,
            what: format!(
                "{} {}{}",
                row.method.as_deref().unwrap_or("?"),
                row.host.as_deref().unwrap_or("?"),
                row.path.as_deref().unwrap_or("")
            ),
            ..State::default()
        };
    }
    app.open(Dialog {
        handle: app.scan_dialog.clone(),
    });
    estimate(app)
}

/// [`ESTIMATE`]: reads the dry run of what the dialog holds now.
pub fn estimate(app: &mut App) -> Cmd<Msg> {
    let (generation, args) = {
        let mut s = app.scan_dialog.lock();
        s.generation += 1;
        s.estimate = Some(Estimate::Loading);
        s.problem = None;
        (s.generation, s.args(true))
    };
    let Some(client) = app.client.clone() else {
        app.scan_dialog.lock().estimate = Some(Estimate::Refused(
            "no engine is connected (no-engine) - fix: teapot proxy start".to_owned(),
        ));
        return Cmd::None;
    };
    let handle = app.scan_dialog.clone();
    Cmd::task(move || {
        let answer = client
            .call(&Call::new("scan.start", args))
            .map(|envelope| envelope.value)
            .map_err(|e| refusal(&e));
        handle.lock().arrived.push((generation, answer));
        Msg::Action(ARRIVED)
    })
}

/// The reason, message and fix of a refusal, as the CLI prints them.
fn refusal(error: &CommandError) -> String {
    let mut text = format!("{} ({})", error.message(), error.reason());
    if let Some(fix) = error.fix() {
        text.push_str(" - fix: ");
        text.push_str(fix);
    }
    text
}

/// The report inside an answer: the report itself, or the CLI's `{"scan":
/// ...}` wrapper of it.
fn report_of(value: Value) -> Result<ScanReport, String> {
    let value = match value {
        Value::Object(mut map) if map.contains_key("scan") => {
            map.remove("scan").unwrap_or(Value::Null)
        }
        other => other,
    };
    teapot_api::registry::from_wire(value)
        .map_err(|e| format!("scan start answered something else: {e}"))
}

/// [`ARRIVED`]: takes in what the workers left.
pub fn arrived(app: &mut App) -> Cmd<Msg> {
    let (estimates, started) = {
        let mut s = app.scan_dialog.lock();
        (
            std::mem::take(&mut s.arrived),
            std::mem::take(&mut s.started),
        )
    };
    {
        let mut s = app.scan_dialog.lock();
        for (generation, answer) in estimates {
            if generation != s.generation {
                continue;
            }
            s.estimate = Some(match answer.and_then(report_of) {
                Ok(report) => Estimate::Ready(Box::new(report)),
                Err(text) => Estimate::Refused(text),
            });
        }
    }
    for started in started {
        on_started(app, started);
    }
    Cmd::None
}

/// Enter, with an estimate shown: asks the engine for the scan, without the
/// person's yes; the engine's confirmation is the question that follows.
pub fn start(app: &mut App) -> Cmd<Msg> {
    let (args, what) = {
        let s = app.scan_dialog.lock();
        (s.args(false), s.what.clone())
    };
    send(app, Call::new("scan.start", args), what)
}

/// A scan call and the answer to it, with the words that name its target
/// (taken when the call was built, never from the dialog later: bn-e3up).
#[derive(Debug)]
struct Started {
    call: Call,
    what: String,
    result: Result<Envelope, CommandError>,
}

fn send(app: &mut App, call: Call, what: String) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        app.show_result(
            Role::Error,
            "scan start: no engine is connected (no-engine) - fix: teapot proxy start",
        );
        return Cmd::None;
    };
    app.show_result(Role::Muted, "scan start: asking the engine…");
    let handle = app.scan_dialog.clone();
    Cmd::task(move || {
        let result = client.call(&call);
        handle.lock().started.push(Started { call, what, result });
        Msg::Action(ARRIVED)
    })
}

fn on_started(app: &mut App, started: Started) {
    let Started { call, what, result } = started;
    match result {
        Ok(envelope) => {
            let job = report_of(envelope.value).ok().and_then(|r| r.job);
            let text = job.map_or_else(
                || "scan start: started".to_owned(),
                |job| format!("scan start: started as job {job} (Jobs view, key 7)"),
            );
            app.show_result(Role::Success, &text);
        }
        Err(error)
            if error.reason() == reason::CONFIRMATION_REQUIRED
                && call.confirmation == Confirmation::None =>
        {
            // This prompt holds its own call and its own words (bn-e3up): a
            // scan dialog opened since, or another prompt, changes neither;
            // No drops them, Yes sends this call once.
            let question = question(&what, &call, &error);
            let confirmed = call.confirmed();
            app.confirm_then("Start scan", question, ("Scan", "Cancel"), move |app| {
                send(app, confirmed, what)
            });
        }
        Err(error) => {
            // bn-e3up: a scope refusal asks "Add <host> to scope and send?".
            // The scan is sent again only when the engine says this call
            // sent nothing (`requests-sent` 0; its pre-flight refusals do),
            // then with the arguments this call named, not what the dialog
            // holds by then, unconfirmed, so the engine's own question
            // ("Scan ...? Active checks send payloads") comes back first.
            // Otherwise the dialog only adds the host.
            let retry = crate::overlays::scope::proves_nothing_sent(&error).then(|| {
                let again = Call::new(call.command, call.args);
                let run: crate::overlays::scope::RetryFn =
                    Box::new(move |app| send(app, again, what));
                run
            });
            crate::overlays::scope::offer_retry(app, &error, retry);
            app.show_result(Role::Error, &format!("scan start: {}", refusal(&error)));
        }
    }
}

/// What the person is asked: the engine's own words for what it will send,
/// and for `--methods all` that requests which change state are repeated.
fn question(what: &str, call: &Call, error: &CommandError) -> String {
    let mut text = format!(
        "Scan {}? Active checks send payloads to the target.",
        fit(what, 80, None).trim_end()
    );
    if call.args["methods"] == "all" {
        text.push_str(
            " Methods: all. Requests that change state (POST, PUT, DELETE, ...) are repeated.",
        );
    }
    if let Some(detail) = error.advice().iter().find(|a| a.kind == WILL_DO) {
        text.push_str(" What it sends: ");
        text.push_str(
            fit(&detail.message, 300, None)
                .trim_end()
                .trim_end_matches('.'),
        );
        text.push('.');
    }
    text
}

/// `text` broken at spaces into rows of at most `width` characters (a word
/// longer than a row is cut by the drawing).
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut rows: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match rows.last_mut() {
            Some(row) if row.chars().count() + 1 + word.chars().count() <= width => {
                row.push(' ');
                row.push_str(word);
            }
            _ => rows.push(word.to_owned()),
        }
    }
    rows
}

/// The estimate rows: what a dry run of the dialog's choices says.
fn draw_estimate(
    surface: &mut Surface<'_, '_>,
    estimate: Option<&Estimate>,
    put: &dyn Fn(&mut Surface<'_, '_>, &str, Role),
) {
    match estimate {
        None | Some(Estimate::Loading) => put(surface, "Estimate: reading…", Role::Muted),
        Some(Estimate::Refused(text)) => {
            let words = format!("Estimate refused: {text}");
            for row in wrap(&words, 66).iter().take(3) {
                put(surface, row, Role::Error);
            }
        }
        Some(Estimate::Ready(report)) => {
            let plan = &report.plan;
            put(
                surface,
                &format!(
                    "Estimate (dry run, nothing sent): {} endpoints, {} points, {} work items",
                    plan.endpoints, plan.points, plan.work
                ),
                Role::Header,
            );
            put(
                surface,
                &format!(
                    "Requests: {} if no probe reacts, at most {}",
                    plan.requests.exact_if_silent, plan.requests.at_most
                ),
                Role::Text,
            );
            let left = plan
                .units_left
                .map_or_else(|| "not metered".to_owned(), |n| n.to_string());
            put(
                surface,
                &format!("Units: up to {}, left in the pass: {left}", plan.units),
                Role::Text,
            );
            if report.methods.points > 0 {
                put(
                    surface,
                    &format!(
                        "{} points skipped for their method (m: all adds {})",
                        report.methods.points, plan.methods_all_adds.at_most
                    ),
                    Role::Muted,
                );
            }
            if plan.state_changing.at_most > 0 {
                put(
                    surface,
                    &format!(
                        "Of them {} may go to state-changing endpoints",
                        plan.state_changing.at_most
                    ),
                    Role::Warning,
                );
            }
        }
    }
}

#[derive(Debug)]
struct Dialog {
    handle: ScanHandle,
}

/// What a key or a click asked the dialog for.
#[derive(Debug, Clone, Copy)]
enum Press {
    Scan,
    Cancel,
    Profile,
    Points,
    Methods,
}

/// The hit target of the dialog's buttons: 0 is Scan, 1 is Cancel.
pub const BUTTON: &str = "scan.button";
/// The hit target of the choice rows: 0 the profile, 1 the points, 2 the
/// methods. A click changes the choice as its key does.
pub const CHOICE: &str = "scan.choice";

impl Modal<Msg> for Dialog {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        // bn-dok4: a click on a choice row changes it as its key does, a
        // click on a button presses it.
        let press = match event {
            Event::Key(key) => match key.code {
                KeyCode::Esc => Press::Cancel,
                KeyCode::Enter => Press::Scan,
                KeyCode::Char('p') => Press::Profile,
                KeyCode::Char('t') => Press::Points,
                KeyCode::Char('m') => Press::Methods,
                _ => return Handled::Consumed,
            },
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
                Some(hit) if hit.target == BUTTON && hit.index == 0 => Press::Scan,
                Some(hit) if hit.target == BUTTON => Press::Cancel,
                Some(hit) if hit.target == CHOICE => match hit.index {
                    0 => Press::Profile,
                    1 => Press::Points,
                    _ => Press::Methods,
                },
                _ => return Handled::Consumed,
            },
            _ => return Handled::Consumed,
        };
        if matches!(press, Press::Cancel) {
            return Handled::Close;
        }
        let mut s = self.handle.lock();
        match press {
            Press::Cancel => Handled::Close,
            Press::Scan => {
                if matches!(s.estimate, Some(Estimate::Ready(_))) {
                    return Handled::CloseWith(Msg::Action(START));
                }
                s.problem = Some(if matches!(s.estimate, Some(Estimate::Refused(_))) {
                    "the estimate was refused: change a choice or cancel".to_owned()
                } else {
                    "wait for the estimate".to_owned()
                });
                Handled::Consumed
            }
            Press::Profile => {
                s.profile = (s.profile + 1) % PROFILES.len();
                drop(s);
                Handled::Emit(Msg::Action(ESTIMATE))
            }
            Press::Points => {
                s.points = (s.points + 1) % POINTS.len();
                drop(s);
                Handled::Emit(Msg::Action(ESTIMATE))
            }
            Press::Methods => {
                s.all_methods = !s.all_methods;
                drop(s);
                Handled::Emit(Msg::Action(ESTIMATE))
            }
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let s = self.handle.lock();
        let width = screen.width.saturating_sub(4).clamp(30, 84);
        let area = screen.centered(width, 16.min(screen.height));
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Scan", Style::new());
        let w = usize::from(inner.width.saturating_sub(2));
        let x = inner.x + 1;
        let y = std::cell::Cell::new(inner.y);
        let put = |surface: &mut Surface<'_, '_>, text: &str, role: Role| {
            if y.get() < inner.bottom() {
                surface.line(
                    Rect::new(x, y.get(), inner.width.saturating_sub(2), 1),
                    &Line::from_spans([Span::role(fit(text, w, None), role)]),
                );
            }
            y.set(y.get() + 1);
        };
        put(surface, &format!("Flow {}: {}", s.flow, s.what), Role::Text);
        for (i, dy) in (1..4).enumerate() {
            let row = Rect::new(x, inner.y + dy, inner.width.saturating_sub(2), 1);
            if row.y < inner.bottom() {
                surface.record_hit(row, CHOICE, i);
            }
        }
        put(
            surface,
            &format!(
                "p profile: {}",
                PROFILES[s.profile].unwrap_or("default ([scan] profile)")
            ),
            Role::Text,
        );
        put(
            surface,
            &format!(
                "t points:  {}",
                POINTS[s.points].unwrap_or("the profile's classes")
            ),
            Role::Text,
        );
        put(
            surface,
            &format!(
                "m methods: {}",
                if s.all_methods {
                    "all (state-changing requests are repeated)"
                } else {
                    "get (GET and HEAD only)"
                }
            ),
            if s.all_methods {
                Role::Warning
            } else {
                Role::Text
            },
        );
        put(surface, "", Role::Text);
        draw_estimate(surface, s.estimate.as_ref(), &put);
        if let Some(problem) = &s.problem {
            put(surface, problem, Role::Error);
        }
        drop(s);
        // bn-dok4: the buttons over the key line, when there is a row for
        // them under what is drawn.
        let buttons = inner.bottom().saturating_sub(2);
        if buttons >= y.get() && buttons > inner.y {
            crate::render_backend::modal::draw_buttons(
                surface,
                Rect::new(x, buttons, inner.width.saturating_sub(2), 1),
                &["Scan", "Cancel"],
                None,
                BUTTON,
            );
        }
        y.set(inner.bottom().saturating_sub(1));
        put(
            surface,
            "Enter: scan (asks first)   Esc: cancel",
            Role::Muted,
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("p".to_owned(), "profile"),
            ("t".to_owned(), "points"),
            ("m".to_owned(), "methods"),
            ("Enter".to_owned(), "scan"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}
