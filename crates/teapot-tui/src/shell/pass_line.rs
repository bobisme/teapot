//! The pass line (plan 9.5, 10.1): pass, time left, requests left; `unbound`;
//! warning colour near the end; the stop reason after a pass stop.
//!
//! The line is data: [`PassLine::apply_status`] reads the `health` of the
//! `proxy status` result the shell polls (`health.gate`, `health.requests`,
//! `health.at`, `health.stop`). The time left is the window end less the
//! engine's own `health.at`, so the TUI never reads a clock. Text from the
//! pass file is escaped before it is drawn.
//!
//! ```text
//! pass example-2026-11  7 h left  412 of 500 requests left
//! pass example-2026-11  STOPPED pass-revoked - run: teapot resume
//! unbound                       (in the header; no row)
//! ```
//!
//! bn-2lnm: when the engine's `proxy status` says whether it runs under
//! playpen (`engine.enforced`), the line says so in words right after the
//! pass id: `(not enforced)` in the warning role (the TUI's own in-process
//! engine is never enforced), or `(enforced)`. A reply that does not say
//! adds nothing.
//!
//! ```text
//! pass example-2026-11 (not enforced)  7 h left  412 of 500 requests left
//! ```
//!
//! It turns to the warning colour in the last [`WARN_WINDOW`] of the window
//! or when a ceiling has a tenth or less left. A pass stop shows its reason
//! until `teapot resume` lifts it (bn-1ih): the reason comes from the gate's
//! latched stop, so it leaves with the latch.
//!
//! bn-1s43: while the engine follows project scripts (`scripts trust
//! --follow`, `health.scripts_following`), the line says so, in the warning
//! colour, with or without a pass: `scripts: following hook, sign (until
//! the engine stops)`. A pass locks the policy, which refuses `--follow`,
//! so the two meet only on an engine whose pass came later.
//!
//! Owner: bn-1i1.

use std::fmt::Write as _;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::toasts::escape;
use crate::render_backend::{Line, Rect, Role, Span, Surface};

/// bn-1s43: the most followed names the line shows.
const FOLLOWING_SHOWN: usize = 8;

/// The last this much of the window is the warning colour.
pub const WARN_WINDOW: Duration = Duration::from_secs(600);

/// What the line knows about the gate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PassState {
    /// No reply yet, or no engine.
    #[default]
    Unknown,
    /// No pass attached.
    Unbound,
    /// The named pass could not be loaded: nothing is permitted.
    Invalid,
    /// A pass is attached.
    Attached,
}

/// A ceiling's units left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Units {
    /// Units left; `None` until the ledger could be read.
    pub left: Option<u64>,
    /// The total in force.
    pub total: u64,
}

impl Units {
    /// A tenth or less of the total is left.
    #[must_use]
    pub const fn low(&self) -> bool {
        match self.left {
            Some(left) => self.total > 0 && left.saturating_mul(10) <= self.total,
            None => false,
        }
    }
}

/// A pass stop that holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// The stop reason (`pass-revoked`, `pass-expired`, `pass-changed`, ...).
    pub reason: String,
    /// The command that lifts it.
    pub fix: String,
}

/// The pass line's state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassLine {
    state: PassState,
    id: String,
    left: Option<Duration>,
    requests: Option<Units>,
    stop: Option<Stop>,
    // bn-1s43: the project scripts the engine follows (`scripts trust --follow`).
    following: Vec<String>,
    // bn-2lnm: whether the engine runs under playpen (`engine.enforced` of
    // `proxy status`); `None` when the reply does not say.
    enforced: Option<bool>,
}

fn s<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    value.pointer(path).and_then(Value::as_str)
}

fn stamp(value: &Value, path: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s(value, path)?, &Rfc3339).ok()
}

/// `7 h`, `42 min`, `30 s`: the coarsest unit that is not zero.
#[must_use]
pub fn span_of(left: Duration) -> String {
    let secs = left.as_secs();
    if secs >= 3600 {
        format!("{} h", secs / 3600)
    } else if secs >= 60 {
        format!("{} min", secs / 60)
    } else {
        format!("{secs} s")
    }
}

impl PassLine {
    /// What the gate said last.
    #[must_use]
    pub const fn state(&self) -> &PassState {
        &self.state
    }

    /// Whether the line has a row (a pass is attached, or failed to load,
    /// or the engine follows project scripts).
    #[must_use]
    pub const fn has_row(&self) -> bool {
        matches!(self.state, PassState::Attached | PassState::Invalid) || !self.following.is_empty()
    }

    /// The project scripts the engine follows (bn-1s43).
    #[must_use]
    pub fn following(&self) -> &[String] {
        &self.following
    }

    /// Whether the header says `unbound`.
    #[must_use]
    pub const fn unbound(&self) -> bool {
        matches!(self.state, PassState::Unbound)
    }

    /// The time left in the window.
    #[must_use]
    pub const fn left(&self) -> Option<Duration> {
        self.left
    }

    /// The units left of the `requests` ceiling.
    #[must_use]
    pub const fn requests(&self) -> Option<Units> {
        self.requests
    }

    /// The pass stop that holds.
    #[must_use]
    pub const fn stop(&self) -> Option<&Stop> {
        self.stop.as_ref()
    }

    /// Nothing is known (the engine cannot be reached).
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Reads a `proxy status` result.
    pub fn apply_status(&mut self, status: &Value) {
        let health = status.get("health").unwrap_or(&Value::Null);
        let gate = health.get("gate").unwrap_or(&Value::Null);
        *self = Self::default();
        // bn-1s43.
        self.following = health
            .get("scripts_following")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .take(FOLLOWING_SHOWN)
                    .map(ToOwned::to_owned)
                    .collect()
            });
        self.enforced = status.pointer("/engine/enforced").and_then(Value::as_bool);
        self.state = match s(gate, "/state") {
            Some("unbound") => PassState::Unbound,
            Some("invalid") => PassState::Invalid,
            Some("bound" | "stopped") => PassState::Attached,
            _ => PassState::Unknown,
        };
        if !matches!(self.state, PassState::Attached | PassState::Invalid) {
            return;
        }
        s(gate, "/pass/id").unwrap_or("?").clone_into(&mut self.id);
        self.left = stamp(gate, "/window/valid_until")
            .zip(stamp(health, "/at"))
            .map(|(until, now)| {
                Duration::from_secs(u64::try_from((until - now).whole_seconds()).unwrap_or(0))
            });
        self.requests = health
            .get("requests")
            .filter(|r| !r.is_null())
            .map(|r| Units {
                left: r.get("left").and_then(Value::as_u64),
                total: r.get("total").and_then(Value::as_u64).unwrap_or(0),
            });
        let reason = s(gate, "/stop_reason")
            .or_else(|| (self.state == PassState::Invalid).then_some("pass-invalid"));
        self.stop = reason.map(|reason| Stop {
            reason: reason.to_owned(),
            fix: s(health, "/stop/latched/fix")
                .unwrap_or(if self.state == PassState::Invalid {
                    "teapot pass show"
                } else {
                    "teapot resume"
                })
                .to_owned(),
        });
    }

    /// Whether the line is in its warning colour: the last ten minutes of the
    /// window, or the last tenth of a ceiling.
    #[must_use]
    pub fn warning(&self) -> bool {
        self.left.is_some_and(|left| left <= WARN_WINDOW) || self.requests.is_some_and(|r| r.low())
    }

    /// bn-1s43: the follow mark, when the engine follows scripts.
    fn following_span(&self) -> Option<Span<'static>> {
        if self.following.is_empty() {
            return None;
        }
        let names: Vec<String> = self.following.iter().map(|n| escape(n)).collect();
        Some(Span::role(
            format!(
                " scripts: following {} (until the engine stops)",
                names.join(", ")
            ),
            Role::Warning,
        ))
    }

    fn spans(&self) -> Vec<Span<'static>> {
        let mut spans = if matches!(self.state, PassState::Attached | PassState::Invalid) {
            self.pass_spans()
        } else {
            Vec::new()
        };
        spans.extend(self.following_span());
        spans
    }

    /// bn-2lnm: `(not enforced)` in the warning role, or `(enforced)`, right
    /// after the pass id so a narrow screen never clips it. Words, not
    /// colour alone. Nothing when the engine's reply does not say.
    fn enforcement_span(&self) -> Option<Span<'static>> {
        Some(if self.enforced? {
            Span::role(" (enforced)", Role::Text)
        } else {
            Span::role(" (not enforced)", Role::Warning)
        })
    }

    fn pass_spans(&self) -> Vec<Span<'static>> {
        let id = escape(&self.id);
        if let Some(stop) = &self.stop {
            let head = if self.state == PassState::Invalid {
                " pass ".to_owned()
            } else {
                format!(" pass {id}")
            };
            let mut spans = vec![Span::role(head, Role::Muted)];
            if self.state != PassState::Invalid {
                spans.extend(self.enforcement_span());
                spans.push(Span::role("  ", Role::Muted));
            }
            spans.push(Span::role(
                format!(
                    "STOPPED {} - run: {}",
                    escape(&stop.reason),
                    escape(&stop.fix)
                ),
                Role::Error,
            ));
            return spans;
        }
        let role = if self.warning() {
            Role::Warning
        } else {
            Role::Text
        };
        let mut spans = vec![Span::role(format!(" pass {id}"), role)];
        spans.extend(self.enforcement_span());
        let mut text = String::new();
        if let Some(left) = self.left {
            let _ = write!(text, "  {} left", span_of(left));
        }
        match self.requests {
            Some(Units {
                left: Some(left),
                total,
            }) => {
                let _ = write!(text, "  {left} of {total} requests left");
            }
            Some(Units { left: None, total }) => {
                let _ = write!(text, "  ? of {total} requests left");
            }
            None => {}
        }
        spans.push(Span::role(text, role));
        spans
    }

    /// Draws the line in `area`.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        if self.has_row() {
            surface.line(area, &Line::from_spans(self.spans()));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[allow(
        clippy::needless_pass_by_value,
        reason = "test helper: call sites build the JSON inline"
    )]
    fn status(until: &str, left: u64, reason: Value) -> Value {
        json!({"running": true, "health": {
            "at": "2026-11-20T10:00:00Z",
            "gate": {"state": "bound", "pass": {"id": "p1"},
                "window": {"valid_until": until}, "stop_reason": reason},
            "requests": {"left": left, "total": 500},
            "stop": {"latched": null}}})
    }

    #[test]
    fn spans_use_the_coarsest_unit() {
        assert_eq!(span_of(Duration::from_secs(7 * 3600 + 5)), "7 h");
        assert_eq!(span_of(Duration::from_secs(600)), "10 min");
        assert_eq!(span_of(Duration::from_secs(59)), "59 s");
    }

    #[test]
    fn the_warning_starts_at_ten_minutes_and_at_a_tenth() {
        let mut line = PassLine::default();
        line.apply_status(&status("2026-11-20T10:10:01Z", 51, Value::Null));
        assert!(!line.warning());
        line.apply_status(&status("2026-11-20T10:10:00Z", 51, Value::Null));
        assert!(line.warning());
        line.apply_status(&status("2026-11-20T18:00:00Z", 50, Value::Null));
        assert!(line.warning());
        line.apply_status(&status("2026-11-20T18:00:00Z", 51, Value::Null));
        assert!(!line.warning());
    }

    #[test]
    fn following_scripts_get_a_row_with_or_without_a_pass() {
        // bn-1s43.
        let mut line = PassLine::default();
        line.apply_status(&json!({"running": true, "health": {
            "gate": {"state": "unbound"}, "scripts_following": ["hook", "s\u{1b}[2J"]}}));
        assert!(line.unbound() && line.has_row());
        let text: String = line.spans().iter().map(|s| s.text.to_string()).collect();
        assert!(text.contains("scripts: following hook, "), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        let mut status = status("2026-11-20T18:00:00Z", 51, Value::Null);
        status["health"]["scripts_following"] = json!(["hook"]);
        line.apply_status(&status);
        let text: String = line.spans().iter().map(|s| s.text.to_string()).collect();
        assert!(text.starts_with(" pass p1"), "{text}");
        assert!(
            text.ends_with("following hook (until the engine stops)"),
            "{text}"
        );
        line.apply_status(&json!({"running": true, "health": {"gate": {"state": "unbound"}}}));
        assert!(!line.has_row());
    }

    #[test]
    fn a_stop_reason_follows_the_gate() {
        let mut line = PassLine::default();
        line.apply_status(&status("2026-11-20T18:00:00Z", 5, json!("pass-revoked")));
        assert_eq!(line.stop().map(|s| s.reason.as_str()), Some("pass-revoked"));
        line.apply_status(&status("2026-11-20T18:00:00Z", 5, Value::Null));
        assert!(line.stop().is_none());
    }
}
