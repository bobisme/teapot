//! Header line: project, `proxy :<port>`, intercept state and paused count,
//! session, findings count, the stop state and a marker when a health counter
//! is unhealthy (plan 10.1, 10.3).
//!
//! The header is data: [`Header::apply_status`] reads the `proxy status`
//! result (`{running, project, engine, health}`) the shell polls. It never
//! reads the engine itself.
//!
//! What is unhealthy ([`problems`]): capture not running, a budget limit
//! being approached, the store writer failed, its queue over four fifths full
//! or its commit lag over five seconds, an index backlog over a thousand
//! bodies, any playpen drop, stop audit rows dropped. Each problem is a short
//! stable code; the marker shows the first and how many more.
//!
//! A listener mode that is not regular (`engine.mode`, bn-ouw4) shows right
//! after the proxy, in words: `reverse -> https://app.example.test` (bn-arg6).
//!
//! Owner: bn-2kd.

use serde_json::Value;

use super::toasts::escape;
use crate::render_backend::cols::{display_cols, prefix};
use crate::render_backend::{Line, Rect, Role, Span, Surface};

/// A commit older than this, in milliseconds, is lag.
pub const COMMIT_LAG_MS: u64 = 5_000;

/// An index backlog over this many bodies is unhealthy.
pub const INDEX_BACKLOG: u64 = 1_000;

/// A queue this full (percent of its bound) is unhealthy.
pub const QUEUE_PERCENT: u64 = 80;

/// What the header knows about the engine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Engine {
    /// No reply yet.
    #[default]
    Unknown,
    /// No engine runs, or it cannot be reached.
    Offline,
    /// An engine runs.
    Running,
}

/// One unhealthy counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Stable short code (`capture`, `writer`, `queue`, `lag`, ...).
    pub code: &'static str,
    /// What is wrong, in words.
    pub detail: String,
}

/// A pass stop that holds until `teapot resume`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latched {
    /// The reason code (`pass-revoked`).
    pub reason: String,
    /// The fixing command.
    pub fix: String,
}

/// Intercept state, as bn-317 reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intercept {
    /// Whether interception is on.
    pub on: bool,
    /// Rules currently able to pause traffic.
    pub active_rules: u32,
    /// Flows held for a decision.
    pub paused: usize,
}

/// The hit target of the `jobs: N` item (bn-31vi); the index is 0.
pub const JOBS: &str = "shell.jobs";

/// The longest recording name kept, in characters.
pub const MAX_REC_NAME: usize = 64;

/// The longest session name the header shows whole; a longer one is cut when
/// the line is short of room (bn-31vi).
pub const SHORT_NAME: usize = 10;

/// What the header knows of the project's default session (bn-31vi).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SessionState {
    /// Not read yet: the header says nothing about it.
    #[default]
    Unknown,
    /// No default session.
    NoDefault,
    /// This session is the default and sends.
    Active(String),
    /// This session is the default and is paused (its requests are held).
    Paused(String),
}

/// One thing the left of the header says (bn-31vi).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// ` teapot `.
    Brand,
    /// The project's name.
    Project,
    /// `proxy :8080` (or offline).
    Proxy,
    /// A listener mode that is not regular.
    Mode,
    /// The intercept state.
    Intercept,
    /// `session: ...`.
    Session,
    /// `jobs: N`.
    Jobs,
    /// `rec: NAME` (a macro recording runs).
    Rec,
    /// `N findings`.
    Findings,
    /// No pass attached.
    Unbound,
}

/// What is dropped, first to last, when the left of the header is too wide.
///
/// See [`fit`]. Brand, project and proxy are never dropped. Within a role the
/// order here holds; every plain item goes before any item in the warning
/// role.
pub const DROP_ORDER: [Key; 7] = [
    Key::Findings,
    Key::Unbound,
    Key::Intercept,
    Key::Jobs,
    Key::Session,
    Key::Mode,
    Key::Rec,
];

/// One item of the header's left side, text already padded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// What it is.
    pub key: Key,
    /// What it says.
    pub text: String,
    /// The shorter text to try before dropping the item, if it has one.
    pub short: Option<String>,
    /// Its colour; `Warning` items go last.
    pub role: Role,
}

impl Item {
    const fn new(key: Key, text: String, role: Role) -> Self {
        Self {
            key,
            text,
            short: None,
            role,
        }
    }

    fn width(&self) -> usize {
        Span::role(self.text.as_str(), self.role).width()
    }
}

fn total(items: &[Item]) -> usize {
    items.iter().map(Item::width).sum()
}

/// Makes `items` fit `width` columns, the one place that decides what a
/// short header loses (bn-31vi):
///
/// 1. nothing, when it fits;
/// 2. an item's shorter text (a long session name cut), in [`DROP_ORDER`];
/// 3. items dropped, every item that is not in the warning role first, each
///    group in [`DROP_ORDER`]. A warning item (a paused session, held
///    flows, a listener mode, a recording) is never dropped while a plain
///    item that can be dropped is left.
///
/// Brand, project and proxy stay; the line then clips as before.
#[must_use]
pub fn fit(mut items: Vec<Item>, width: usize) -> Vec<Item> {
    for key in DROP_ORDER {
        if total(&items) <= width {
            return items;
        }
        if let Some(item) = items.iter_mut().find(|i| i.key == key)
            && let Some(short) = item.short.take()
        {
            item.text = short;
        }
    }
    let mut order: Vec<Key> = DROP_ORDER.to_vec();
    order.sort_by_key(|key| {
        items
            .iter()
            .find(|i| i.key == *key)
            .is_some_and(|i| i.role == Role::Warning)
    });
    for key in order {
        if total(&items) <= width {
            break;
        }
        items.retain(|i| i.key != key);
    }
    items
}

/// The header's state.
#[derive(Debug, Clone, Default)]
pub struct Header {
    engine: Engine,
    project: String,
    listener: Option<String>,
    intercept: Option<Intercept>,
    session: SessionState,
    /// Running jobs, from `proxy status` (`pending.active_jobs`); shown
    /// only while above zero.
    jobs: Option<u64>,
    /// bn-1752: the macro being recorded, if one is.
    recording: Option<(String, Option<u64>)>,
    findings: Option<u64>,
    problems: Vec<Problem>,
    latched: Option<Latched>,
    stopped: Option<usize>,
    unbound: bool,
    /// bn-arg6: the listener mode in words (`reverse -> https://target`),
    /// only when it is not regular (`engine.mode` of `proxy status`).
    mode: Option<String>,
    /// bn-1n7m: the SSH destination of an engine on another host (`teapot
    /// --remote`), shown before the project: `jump:shop`.
    remote: Option<String>,
}

/// bn-arg6: `engine.mode` (`reverse:https://target`) in words for the
/// header (`reverse -> https://target`); `None` for regular or no mode.
fn mode_words(mode: &str) -> Option<String> {
    if mode.is_empty() || mode == "regular" {
        return None;
    }
    Some(match mode.split_once(':') {
        Some((word, url)) => format!("{word} -> {url}"),
        None => mode.to_owned(),
    })
}

fn u(value: &Value, path: &str) -> Option<u64> {
    value.pointer(path).and_then(Value::as_u64)
}

fn s<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    value.pointer(path).and_then(Value::as_str)
}

/// The unhealthy counters in `health` (the `health` object of `proxy
/// status`), in a fixed order.
#[must_use]
pub fn problems(health: &Value) -> Vec<Problem> {
    let mut out = Vec::new();
    let mut add = |code, detail: String| out.push(Problem { code, detail });
    if let Some(state) = s(health, "/capture/state")
        && state != "capturing"
    {
        let why = s(health, "/capture/reason").unwrap_or("see proxy status");
        add("capture", format!("capture {state}: {why}"));
    }
    if let Some(limit) = s(health, "/capture/warning") {
        add("budget", format!("the {limit} limit is near"));
    }
    if let Some(state) = s(health, "/capture/writer/state")
        && state == "failed"
    {
        add("writer", "the store writer failed".to_owned());
    }
    for (queued, limit) in [
        (
            "/capture/writer/queued_records",
            "/capture/writer/queue_records_limit",
        ),
        (
            "/capture/writer/queued_bytes",
            "/capture/writer/queue_bytes_limit",
        ),
    ] {
        if let (Some(q), Some(l)) = (u(health, queued), u(health, limit))
            && l > 0
            && q.saturating_mul(100) >= l.saturating_mul(QUEUE_PERCENT)
        {
            add("queue", format!("writer queue {q} of {l}"));
            break;
        }
    }
    if let Some(ms) = u(health, "/capture/writer/oldest_uncommitted_ms")
        && ms > COMMIT_LAG_MS
    {
        add("lag", format!("oldest uncommitted record is {ms} ms old"));
    }
    if let Some(n) = u(health, "/pending/index_backlog")
        && n > INDEX_BACKLOG
    {
        add("index", format!("{n} bodies wait for the index"));
    }
    if let Some(n) = u(health, "/pending/playpen_last_drops")
        && n > 0
    {
        add("drops", format!("playpen dropped {n} connections"));
    }
    if let Some(n) = u(health, "/stop/audit_dropped")
        && n > 0
    {
        add("audit", format!("{n} stop audit rows were dropped"));
    }
    out
}

impl Header {
    /// What the header knows of the engine.
    #[must_use]
    pub const fn engine(&self) -> &Engine {
        &self.engine
    }

    /// The unhealthy counters of the last status.
    #[must_use]
    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    /// The latched pass stop, if the last status showed one.
    #[must_use]
    pub const fn latched(&self) -> Option<&Latched> {
        self.latched.as_ref()
    }

    /// How many items the last operator stop cancelled, until new work
    /// starts.
    #[must_use]
    pub const fn stopped(&self) -> Option<usize> {
        self.stopped
    }

    /// The engine cannot be reached.
    pub fn offline(&mut self) {
        self.engine = Engine::Offline;
        self.problems.clear();
        self.latched = None;
        self.jobs = None;
        self.recording = None;
    }

    /// Sets the intercept state (bn-317 calls this through
    /// `App::set_intercept` when its queue changes).
    pub const fn set_intercept(&mut self, intercept: Option<Intercept>) {
        self.intercept = intercept;
    }

    /// Sets what the header says of the default session (bn-31vi).
    pub fn set_session(&mut self, session: SessionState) {
        self.session = session;
    }

    /// The default session as the header knows it.
    #[must_use]
    pub const fn session(&self) -> &SessionState {
        &self.session
    }

    /// The running jobs count the header shows, if any run.
    #[must_use]
    pub const fn jobs(&self) -> Option<u64> {
        self.jobs
    }

    /// Sets the recording indicator: the macro's name and, when the status
    /// carries one, its flow count; `None` for no recording (bn-1752).
    pub fn set_recording(&mut self, recording: Option<(String, Option<u64>)>) {
        self.recording = recording;
    }

    /// The recording shown, if one runs.
    #[must_use]
    pub const fn recording(&self) -> Option<&(String, Option<u64>)> {
        self.recording.as_ref()
    }

    /// Sets the findings count; `None` hides it (until M5).
    pub const fn set_findings(&mut self, findings: Option<u64>) {
        self.findings = findings;
    }

    /// Whether no pass is attached.
    pub const fn set_unbound(&mut self, unbound: bool) {
        self.unbound = unbound;
    }

    /// Records that the stop key cancelled `cancelled` items.
    pub const fn stopped_now(&mut self, cancelled: usize) {
        self.stopped = Some(cancelled);
    }

    /// The full path to the active project.
    #[must_use]
    pub fn project_path(&self) -> Option<&str> {
        (!self.project.is_empty()).then_some(self.project.as_str())
    }

    /// Sets the project path before the first status reply arrives.
    pub fn set_project_path(&mut self, path: String) {
        self.project = path;
    }

    /// bn-1n7m: the engine is on `dest`, over SSH.
    pub fn set_remote(&mut self, dest: String) {
        self.remote = Some(dest);
    }

    /// bn-1n7m: the SSH destination of the engine, if it is on another host.
    #[must_use]
    pub fn remote(&self) -> Option<&str> {
        self.remote.as_deref()
    }

    /// Reads a `proxy status` result.
    pub fn apply_status(&mut self, status: &Value) {
        if !status
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            self.offline();
            return;
        }
        self.engine = Engine::Running;
        let engine = status.get("engine");
        if let Some(path) = engine
            .and_then(|e| s(e, "/project"))
            .or_else(|| s(status, "/project"))
        {
            path.clone_into(&mut self.project);
        }
        self.listener = engine
            .and_then(|e| s(e, "/listener"))
            .map(|l| l.rsplit(':').next().unwrap_or(l).to_owned());
        // bn-arg6: a mode that is not regular is shown.
        self.mode = engine.and_then(|e| s(e, "/mode")).and_then(mode_words);
        let health = status.get("health").unwrap_or(&Value::Null);
        self.problems = problems(health);
        // bn-31vi: the running jobs come with the status already polled, so
        // the header asks nothing more for them.
        self.jobs = u(health, "/pending/active_jobs").filter(|n| *n > 0);
        // bn-1752: `health.macro_recording` is `{name, started_at,
        // after_flow, session}` while a recording runs, else null. It has no
        // flow count today; a `flows` number is shown if it ever carries one.
        self.recording = health
            .pointer("/macro_recording/name")
            .and_then(Value::as_str)
            .map(|name| {
                (
                    name.chars().take(MAX_REC_NAME).collect(),
                    u(health, "/macro_recording/flows"),
                )
            });
        self.latched = health.pointer("/stop/latched").and_then(|l| {
            Some(Latched {
                reason: l.get("reason")?.as_str()?.to_owned(),
                fix: l
                    .get("fix")
                    .and_then(Value::as_str)
                    .unwrap_or("teapot resume")
                    .to_owned(),
            })
        });
        if u(health, "/stop/in_flight").unwrap_or(0) > 0 {
            self.stopped = None;
        }
    }

    /// The text that goes after `teapot` and the project: proxy, intercept,
    /// session and findings.
    fn left(&self) -> Vec<Item> {
        let mut spans = vec![Item::new(Key::Brand, " teapot ".to_owned(), Role::Header)];
        let remote = self
            .remote
            .as_deref()
            .map_or_else(String::new, |dest| format!("{}:", escape(dest)));
        if !self.project.is_empty() {
            let name = self.project.rsplit('/').find(|part| !part.is_empty());
            spans.push(Item::new(
                Key::Project,
                format!("{remote}{} ", escape(name.unwrap_or(&self.project))),
                Role::Text,
            ));
        } else if !remote.is_empty() {
            spans.push(Item::new(Key::Project, format!("{remote} "), Role::Text));
        }
        let (proxy, role) = match (&self.engine, &self.listener) {
            (Engine::Running, Some(port)) => (format!(" proxy :{} ", escape(port)), Role::Success),
            (Engine::Running, None) => (" proxy ".to_owned(), Role::Success),
            (Engine::Offline, _) => (" proxy offline ".to_owned(), Role::Error),
            (Engine::Unknown, _) => (" proxy ? ".to_owned(), Role::Muted),
        };
        spans.push(Item::new(Key::Proxy, proxy, role));
        // bn-arg6: right after the proxy, so a narrow terminal keeps it.
        if let (Engine::Running, Some(mode)) = (&self.engine, &self.mode) {
            spans.push(Item::new(
                Key::Mode,
                format!(" {} ", escape(mode)),
                Role::Warning,
            ));
        }
        let intercept = match self.intercept {
            None => "intercept -".to_owned(),
            Some(Intercept { on: false, .. }) => "intercept off".to_owned(),
            // bn-1xbo: on with no rule pauses nothing; it reads as idle.
            Some(Intercept {
                on: true,
                paused: 0,
                active_rules: 0,
            }) => "intercept on, idle: no rules".to_owned(),
            Some(Intercept {
                on: true,
                paused: 0,
                ..
            }) => "intercept on".to_owned(),
            Some(Intercept {
                on: true, paused, ..
            }) => format!("intercept on, {paused} held"),
        };
        // Held flows warn; rules that can pause are plain text; off and idle
        // are muted.
        let role = match self.intercept {
            Some(i) if i.paused > 0 => Role::Warning,
            Some(i) if i.on && i.active_rules > 0 => Role::Text,
            _ => Role::Muted,
        };
        spans.push(Item::new(Key::Intercept, format!(" {intercept} "), role));
        if let Some(item) = self.session_item() {
            spans.push(item);
        }
        if let Some(n) = self.jobs {
            spans.push(Item::new(Key::Jobs, format!(" jobs: {n} "), Role::Text));
        }
        // A recording a person forgot must be seen, so it is in the warning
        // role. The count goes before the name is cut.
        if let Some((name, flows)) = &self.recording {
            let name = escape(name);
            let mut item = Item::new(Key::Rec, format!(" rec: {name} "), Role::Warning);
            if let Some(n) = flows {
                item.short = Some(item.text.clone());
                item.text = format!(" rec: {name} ({n}) ");
            }
            spans.push(item);
        }
        if let Some(n) = self.findings {
            spans.push(Item::new(
                Key::Findings,
                format!(" {n} findings "),
                Role::Text,
            ));
        }
        if self.unbound {
            spans.push(Item::new(Key::Unbound, " no pass ".to_owned(), Role::Muted));
        }
        spans
    }

    /// `session: alice`, `session: alice (paused)` (warning) or `session:
    /// none`; nothing before the first read (bn-31vi). The name is the
    /// person's own and goes through the same escape as every header text.
    fn session_item(&self) -> Option<Item> {
        let (name, paused) = match &self.session {
            SessionState::Unknown => return None,
            SessionState::NoDefault => {
                return Some(Item::new(
                    Key::Session,
                    " session: none ".to_owned(),
                    Role::Text,
                ));
            }
            SessionState::Active(name) => (name, false),
            SessionState::Paused(name) => (name, true),
        };
        let words = |name: &str| {
            if paused {
                format!(" session: {} (paused) ", escape(name))
            } else {
                format!(" session: {} ", escape(name))
            }
        };
        let mut item = Item::new(
            Key::Session,
            words(name),
            if paused { Role::Warning } else { Role::Text },
        );
        // The short form: the escaped name cut to SHORT_NAME columns.
        let shown = escape(name);
        if display_cols(&shown) > SHORT_NAME {
            let (end, _) = prefix(&shown, SHORT_NAME);
            item.short = Some(words(&format!("{}…", &shown[..end])));
        }
        Some(item)
    }

    /// The alerts, right-aligned: the stop state first, then the health
    /// marker.
    fn right(&self) -> Vec<Span<'static>> {
        let mut spans = Vec::new();
        if let Some(latched) = &self.latched {
            spans.push(Span::role(
                format!(
                    " STOPPED {} - {} ",
                    escape(&latched.reason),
                    escape(&latched.fix)
                ),
                Role::Error,
            ));
        } else if let Some(n) = self.stopped {
            spans.push(Span::role(
                format!(" stopped: {n} cancelled "),
                Role::Warning,
            ));
        }
        if let Some(first) = self.problems.first() {
            let more = self.problems.len() - 1;
            let text = if more == 0 {
                format!(" ! {} ", first.code)
            } else {
                format!(" ! {} +{more} ", first.code)
            };
            spans.push(Span::role(text, Role::Warning));
        }
        spans
    }

    /// Draws the header in `area`.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let right = Line::from_spans(self.right());
        let width = u16::try_from(right.width())
            .unwrap_or(area.width)
            .min(area.width);
        let left_width = area.width.saturating_sub(width);
        // bn-31vi: what does not fit is shortened or dropped by `fit`.
        let items = fit(self.left(), usize::from(left_width));
        surface.line(
            Rect::new(area.x, area.y, left_width, area.height),
            &Line::from_spans(
                items
                    .iter()
                    .map(|item| Span::role(item.text.clone(), item.role)),
            ),
        );
        // bn-31vi: `jobs: N` is a click target.
        let mut x = area.x;
        for item in &items {
            let width = u16::try_from(item.width()).unwrap_or(u16::MAX);
            if item.key == Key::Jobs {
                let rect = Rect::new(x, area.y, width, 1).intersection(Rect::new(
                    area.x,
                    area.y,
                    left_width,
                    area.height,
                ));
                if !rect.is_empty() {
                    surface.record_hit(rect, JOBS, 0);
                }
            }
            x = x.saturating_add(width);
        }
        if width > 0 {
            surface.line(
                Rect::new(area.right() - width, area.y, width, area.height),
                &right,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn healthy() -> Value {
        json!({
            "capture": {"state": "capturing", "warning": null,
                "writer": {"state": "running", "queued_records": 1, "queue_records_limit": 100,
                    "queued_bytes": 10, "queue_bytes_limit": 1000, "oldest_uncommitted_ms": 3}},
            "pending": {"index_backlog": null, "playpen_last_drops": null},
            "stop": {"latched": null, "audit_dropped": 0, "in_flight": 0}
        })
    }

    #[test]
    fn a_healthy_snapshot_has_no_problem_and_each_bad_counter_has_one() {
        assert_eq!(problems(&healthy()).len(), 0);
        let mut h = healthy();
        h["capture"]["state"] = json!("capture-failed");
        h["capture"]["writer"]["queued_records"] = json!(80);
        h["capture"]["writer"]["oldest_uncommitted_ms"] = json!(9000);
        h["pending"]["index_backlog"] = json!(5000);
        h["pending"]["playpen_last_drops"] = json!(2);
        h["capture"]["warning"] = json!("store");
        h["stop"]["audit_dropped"] = json!(1);
        let codes: Vec<_> = problems(&h).iter().map(|p| p.code).collect();
        assert_eq!(
            codes,
            [
                "capture", "budget", "queue", "lag", "index", "drops", "audit"
            ]
        );
    }

    #[test]
    fn offline_and_latched_come_from_the_status() {
        let mut header = Header::default();
        header.apply_status(&json!({"running": false, "project": "/p"}));
        assert_eq!(header.engine(), &Engine::Offline);
        let mut h = healthy();
        h["stop"]["latched"] = json!({"reason": "pass-revoked", "fix": "teapot resume"});
        header.apply_status(&json!({"running": true, "project": "/p/shop",
            "engine": {"project": "/p/shop", "listener": "127.0.0.1:8080"}, "health": h}));
        assert_eq!(
            header.latched().map(|l| l.reason.as_str()),
            Some("pass-revoked")
        );
        assert_eq!(header.problems().len(), 0);
    }

    fn full() -> Header {
        let mut header = Header::default();
        header.apply_status(&json!({"running": true, "project": "/p/shop",
            "engine": {"project": "/p/shop", "listener": "127.0.0.1:8080",
                "mode": "reverse:https://app.example.test"},
            "health": {"pending": {"active_jobs": 2}}}));
        header.set_intercept(Some(Intercept {
            on: true,
            active_rules: 1,
            paused: 0,
        }));
        header.set_session(SessionState::Paused("alice-the-long-name".to_owned()));
        header.set_recording(Some(("login".to_owned(), None)));
        header.set_findings(Some(12));
        header.set_unbound(true);
        header
    }

    fn keys(items: &[Item]) -> Vec<Key> {
        items.iter().map(|i| i.key).collect()
    }

    /// bn-31vi: the one drop order. Shrinking the width one column at a time
    /// only ever removes things: the plain items go first in `DROP_ORDER`, a
    /// warning item is never dropped while a plain droppable one is left,
    /// and brand, project and proxy stay.
    #[test]
    fn the_header_drops_plain_items_before_any_warning_item() {
        let header = full();
        let all = header.left();
        assert_eq!(
            keys(&all),
            [
                Key::Brand,
                Key::Project,
                Key::Proxy,
                Key::Mode,
                Key::Intercept,
                Key::Session,
                Key::Jobs,
                Key::Rec,
                Key::Findings,
                Key::Unbound
            ]
        );
        for width in (0..=total(&all)).rev() {
            let kept = fit(all.clone(), width);
            // Brand, project and proxy are never dropped.
            for key in [Key::Brand, Key::Project, Key::Proxy] {
                assert!(keys(&kept).contains(&key), "{key:?} at {width}");
            }
            // A warning item is kept while any droppable plain item is.
            let plain_left = kept
                .iter()
                .any(|i| DROP_ORDER.contains(&i.key) && i.role != Role::Warning);
            if plain_left {
                for key in [Key::Mode, Key::Rec, Key::Session] {
                    assert!(keys(&kept).contains(&key), "{key:?} dropped at {width}");
                }
            }
        }
        // The order they go in: findings, unbound, then the plain intercept
        // and jobs, then the warnings in `DROP_ORDER` (session paused, mode,
        // rec).
        let mut gone = Vec::new();
        let mut last = keys(&all);
        for width in (0..=total(&all)).rev() {
            let now = keys(&fit(all.clone(), width));
            for key in &last {
                if !now.contains(key) && !gone.contains(key) {
                    gone.push(*key);
                }
            }
            last = now;
        }
        assert_eq!(
            gone,
            [
                Key::Findings,
                Key::Unbound,
                Key::Intercept,
                Key::Jobs,
                Key::Session,
                Key::Mode,
                Key::Rec
            ]
        );
    }

    #[test]
    fn a_plain_session_goes_before_a_warning_mode_and_a_long_name_is_cut_first() {
        let mut header = full();
        header.set_session(SessionState::Active("alice-the-long-name".to_owned()));
        let all = header.left();
        // First the name is cut, with nothing dropped.
        let cut_width = total(&all) - 8;
        let kept = fit(all.clone(), cut_width);
        assert_eq!(keys(&kept), keys(&all));
        let session = kept.iter().find(|i| i.key == Key::Session).map(|i| &i.text);
        assert_eq!(session.map(String::as_str), Some(" session: alice-the-… "));
        // A plain session goes before the warning mode and recording.
        let mut gone = Vec::new();
        for width in (0..=total(&all)).rev() {
            let now = keys(&fit(all.clone(), width));
            for key in DROP_ORDER {
                if !now.contains(&key) && !gone.contains(&key) {
                    gone.push(key);
                }
            }
        }
        assert_eq!(
            gone,
            [
                Key::Findings,
                Key::Unbound,
                Key::Intercept,
                Key::Jobs,
                Key::Session,
                Key::Mode,
                Key::Rec
            ]
        );
    }

    #[test]
    fn the_recording_count_goes_before_anything_is_dropped_and_the_name_is_never_cut() {
        let mut header = Header::default();
        header.apply_status(&json!({"running": true, "project": "/p/shop",
            "health": {"macro_recording": {"name": "checkout", "started_at": "x",
                "after_flow": 4, "session": null}}}));
        // The engine's field carries no count today.
        assert_eq!(header.recording(), Some(&("checkout".to_owned(), None)));
        header.apply_status(&json!({"running": true, "project": "/p/shop",
            "health": {"macro_recording": {"name": "checkout", "flows": 12}}}));
        let all = header.left();
        let rec = |items: &[Item]| {
            items
                .iter()
                .find(|i| i.key == Key::Rec)
                .map(|i| i.text.clone())
        };
        assert_eq!(rec(&all).as_deref(), Some(" rec: checkout (12) "));
        let kept = fit(all.clone(), total(&all) - 1);
        assert_eq!(rec(&kept).as_deref(), Some(" rec: checkout "));
        assert_eq!(keys(&kept), keys(&all), "nothing dropped for the count");
        // Gone with the recording at the next status.
        header.apply_status(&json!({"running": true, "health": {"macro_recording": null}}));
        assert_eq!(header.recording(), None);
        assert!(!header.left().iter().any(|i| i.key == Key::Rec));
    }

    #[test]
    fn session_and_jobs_words() {
        let mut header = Header::default();
        let words = |h: &Header| -> String { h.left().iter().map(|i| i.text.as_str()).collect() };
        assert!(!words(&header).contains("session"));
        header.set_session(SessionState::NoDefault);
        assert!(words(&header).contains(" session: none "));
        header.set_session(SessionState::Active("alice".to_owned()));
        assert!(words(&header).contains(" session: alice "));
        header.set_session(SessionState::Paused("alice".to_owned()));
        let item = header.session_item().expect("shown");
        assert_eq!(item.text, " session: alice (paused) ");
        assert_eq!(item.role, Role::Warning);
        // Jobs show only while they run; the status carries the count.
        assert_eq!(header.jobs(), None);
        header.apply_status(&json!({"running": true, "health": {"pending": {"active_jobs": 0}}}));
        assert_eq!(header.jobs(), None);
        header.apply_status(&json!({"running": true, "health": {"pending": {"active_jobs": 2}}}));
        assert_eq!(header.jobs(), Some(2));
        assert!(words(&header).contains(" jobs: 2 "));
        header.offline();
        assert_eq!(header.jobs(), None);
    }

    #[test]
    fn only_a_mode_that_is_not_regular_is_put_in_words() {
        assert_eq!(mode_words("regular"), None);
        assert_eq!(mode_words(""), None);
        assert_eq!(
            mode_words("reverse:https://app.example.test").as_deref(),
            Some("reverse -> https://app.example.test")
        );
        assert_eq!(
            mode_words("upstream:http://corp:3128").as_deref(),
            Some("upstream -> http://corp:3128")
        );
    }

    /// bn-1xbo: on with no rule reads as idle, and off, idle, armed and
    /// holding stay distinct in words and in role.
    #[test]
    fn intercept_on_with_no_rule_reads_as_idle() {
        let item = |intercept: Option<Intercept>| {
            let mut header = Header::default();
            header.set_intercept(intercept);
            let item = header
                .left()
                .into_iter()
                .find(|i| i.key == Key::Intercept)
                .expect("the intercept item");
            (item.text, item.role)
        };
        let state = |on, active_rules, paused| {
            Some(Intercept {
                on,
                active_rules,
                paused,
            })
        };
        let off = item(state(false, 0, 0));
        let idle = item(state(true, 0, 0));
        let armed = item(state(true, 2, 0));
        let holding = item(state(true, 2, 3));
        assert_eq!(off, (" intercept off ".to_owned(), Role::Muted));
        assert_eq!(
            idle,
            (" intercept on, idle: no rules ".to_owned(), Role::Muted)
        );
        assert_eq!(armed, (" intercept on ".to_owned(), Role::Text));
        assert_eq!(
            holding,
            (" intercept on, 3 held ".to_owned(), Role::Warning)
        );
        assert_eq!(item(None).0, " intercept - ");
    }

    /// bn-y6tby: the short form of a session name is the name cut to
    /// `SHORT_NAME` columns, not characters.
    #[test]
    fn a_session_name_is_cut_by_columns_in_the_short_form() {
        let header = Header {
            session: SessionState::Active("日本語日本語日本語日本語".to_owned()),
            ..Header::default()
        };
        let item = header.session_item().expect("a session item");
        let short = item.short.expect("a short form");
        // " session: " + the name in SHORT_NAME columns + "… ".
        let room = display_cols(" session:  ") + SHORT_NAME + 1;
        assert!(display_cols(&short) <= room, "{short}");
        assert!(short.contains("日本語日本…"), "{short}");
    }
}
