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
    /// Flows held for a decision.
    pub paused: usize,
}

/// The header's state.
#[derive(Debug, Clone, Default)]
pub struct Header {
    engine: Engine,
    project: String,
    listener: Option<String>,
    intercept: Option<Intercept>,
    session: Option<String>,
    findings: Option<u64>,
    problems: Vec<Problem>,
    latched: Option<Latched>,
    stopped: Option<usize>,
    unbound: bool,
    /// bn-arg6: the listener mode in words (`reverse -> https://target`),
    /// only when it is not regular (`engine.mode` of `proxy status`).
    mode: Option<String>,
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
    }

    /// Sets the intercept state (bn-317 calls this through
    /// `App::set_intercept` when its queue changes).
    pub const fn set_intercept(&mut self, intercept: Option<Intercept>) {
        self.intercept = intercept;
    }

    /// Names the session in use (`-` shows until M4).
    pub fn set_session(&mut self, session: Option<String>) {
        self.session = session;
    }

    /// Sets the findings count; `None` hides it (until M5).
    pub const fn set_findings(&mut self, findings: Option<u64>) {
        self.findings = findings;
    }

    /// Whether no pass is attached: the header then says `unbound` (bn-1i1).
    pub const fn set_unbound(&mut self, unbound: bool) {
        self.unbound = unbound;
    }

    /// Records that the stop key cancelled `cancelled` items.
    pub const fn stopped_now(&mut self, cancelled: usize) {
        self.stopped = Some(cancelled);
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
        self.project = engine
            .and_then(|e| s(e, "/project"))
            .or_else(|| s(status, "/project"))
            .map_or_else(String::new, |p| {
                p.rsplit('/').next().unwrap_or(p).to_owned()
            });
        self.listener = engine
            .and_then(|e| s(e, "/listener"))
            .map(|l| l.rsplit(':').next().unwrap_or(l).to_owned());
        // bn-arg6: a mode that is not regular is shown.
        self.mode = engine.and_then(|e| s(e, "/mode")).and_then(mode_words);
        let health = status.get("health").unwrap_or(&Value::Null);
        self.problems = problems(health);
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
    fn left(&self) -> Vec<Span<'static>> {
        let mut spans = vec![Span::role(" teapot ", Role::Header)];
        if !self.project.is_empty() {
            spans.push(Span::role(
                format!("{} ", escape(&self.project)),
                Role::Text,
            ));
        }
        let (proxy, role) = match (&self.engine, &self.listener) {
            (Engine::Running, Some(port)) => (format!(" proxy :{} ", escape(port)), Role::Success),
            (Engine::Running, None) => (" proxy ".to_owned(), Role::Success),
            (Engine::Offline, _) => (" proxy offline ".to_owned(), Role::Error),
            (Engine::Unknown, _) => (" proxy ? ".to_owned(), Role::Muted),
        };
        spans.push(Span::role(proxy, role));
        // bn-arg6: right after the proxy, so a narrow terminal keeps it.
        if let (Engine::Running, Some(mode)) = (&self.engine, &self.mode) {
            spans.push(Span::role(format!(" {} ", escape(mode)), Role::Warning));
        }
        let intercept = match self.intercept {
            None => "intercept -".to_owned(),
            Some(Intercept { on: false, .. }) => "intercept off".to_owned(),
            Some(Intercept {
                on: true,
                paused: 0,
            }) => "intercept on".to_owned(),
            Some(Intercept { on: true, paused }) => format!("intercept on, {paused} held"),
        };
        let held = self.intercept.is_some_and(|i| i.paused > 0);
        spans.push(Span::role(
            format!(" {intercept} "),
            if held { Role::Warning } else { Role::Muted },
        ));
        let session = self
            .session
            .as_deref()
            .map_or_else(|| "-".to_owned(), escape);
        spans.push(Span::role(format!(" session {session} "), Role::Muted));
        if let Some(n) = self.findings {
            spans.push(Span::role(format!(" {n} findings "), Role::Text));
        }
        if self.unbound {
            spans.push(Span::role(" unbound ", Role::Muted));
        }
        spans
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
        surface.line(
            Rect::new(area.x, area.y, left_width, area.height),
            &Line::from_spans(self.left()),
        );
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
}
