//! `teapot stop` and `teapot resume` arguments and results (plan 4, 5.4, 9.5): what
//! was cancelled; why a resume is refused.
//!
//! - `teapot stop` halts every job and all traffic teapot originates
//!   (replays, sends, edited intercept resumes, rule-originated requests).
//!   It is one-shot: relayed traffic keeps flowing under `pass.relay` and new
//!   commands are accepted at once. Every Lua job of the check state is a
//!   `job` here (bn-pba0); Lua hooks are not jobs and run on relayed traffic
//!   as before. It only narrows, so it asks for no
//!   confirmation. With nothing to stop (or no engine) it succeeds.
//! - `teapot resume` lifts a latched *pass* stop (revoked, unreadable,
//!   invalid, another approval) once the pass file is valid again: it
//!   re-reads and re-checks the pass and widens nothing. Refused with exit
//!   4 while the pass is still not valid, and always after the window
//!   ended (a later `valid_until` is ignored until the engine starts
//!   again).
//!
//! Owner: bn-1ih.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{Command, CommandSpec, Example, NoArgs};

/// One piece of originated work a stop cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CancelledWork {
    /// The work's number in the engine.
    pub id: u64,
    /// `replay`, `send`, `intercept-resume`, `rule` or `job`.
    pub kind: String,
    /// What it was (`replay of flow 412`).
    pub label: String,
    /// The job it belonged to, if any.
    #[serde(default)]
    pub job: Option<u64>,
    /// Originated bytes it had sent before the stop; its flow is
    /// `interrupted` and is never retried.
    pub sent_before_stop: u64,
    /// Whether `sent_before_stop` is an exact known physical count. False
    /// when an alternate upstream may have emitted a rebuilt request without
    /// exposing its physical representation. Missing in an older
    /// mixed-version response decodes conservatively as false.
    #[serde(default)]
    pub sent_before_stop_known: bool,
}

/// A latched pass stop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LatchedStop {
    /// `pass-revoked`, `pass-expired`, `pass-changed`, `pass-unreadable` or
    /// `pass-invalid`.
    pub reason: String,
    /// The gate's refusal line without the recovery guidance in `fix`.
    pub message: String,
    /// When it latched, RFC 3339 (empty for a pass that could not be loaded
    /// at start).
    pub at: String,
    /// Whether `teapot resume` can lift it once the pass is valid again.
    pub resumable: bool,
    /// The fixing step.
    pub fix: crate::registry::CommandLine,
}

/// The result of `teapot stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Stopped {
    /// Whether an engine runs for the project (nothing to stop without one).
    pub running: bool,
    /// The stop reason: `operator`.
    pub reason: String,
    /// The engine's stop generation after this stop (0 with no engine).
    pub generation: u64,
    /// The originated work cancelled; empty when nothing was running.
    pub cancelled: Vec<CancelledWork>,
    /// A pass stop that was already latched and stays latched.
    #[serde(default)]
    pub latched: Option<LatchedStop>,
}

/// `teapot stop`: halt every job and all originated traffic now.
#[derive(Debug)]
pub struct StopCommand;

impl Command for StopCommand {
    type Args = NoArgs;
    type Output = Stopped;
    const SPEC: CommandSpec = CommandSpec::new(
        "stop",
        "Halt every job and all traffic teapot originates, now",
        "stop",
    )
    .about(
        "Cancels every replay, send, edited intercept resume, rule-originated request and \
         job in flight before its next byte is written: a request already partly written is \
         cut, its flow marked interrupted with the reason and never retried. It is one-shot: \
         traffic the browser or another client sends through the proxy keeps flowing under \
         pass.relay, and new commands are accepted at once without `teapot resume`. It only \
         narrows, so it asks for no confirmation. Exit 0, also when nothing was running or no \
         engine runs. The stop is in the audit log and in `teapot proxy status`. Script jobs \
         (script commands, `scripts run`) are jobs: each running one ends at once, even one \
         only sleeping or reading flows, with exit 4, reason `operator` and error kind \
         `stopped`, and is listed as cancelled. Hooks are not jobs: they keep running on \
         relayed traffic, which a stop does not halt, and their edits follow the rules of any \
         edit to relayed traffic (scope and pass checks; under a pass stop the gate refuses \
         as before).",
    )
    .mutating()
    .offline()
    .examples(&[
        Example::new("Stop everything teapot sends", "teapot stop"),
        Example::new("And list what was cancelled", "teapot stop --json"),
    ])
    .workflow(&[
        Example::new("Stop at once", "teapot stop --json").output(
            r#"{"stop":{"running":true,"reason":"operator","generation":1,"cancelled":[{"id":3,"kind":"replay",...}],"latched":null},"advice":[]}"#,
        ),
        Example::new("See the stop and what is latched", "teapot proxy status --json"),
    ]);
}

/// The result of `teapot resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Resumed {
    /// Whether an engine runs for the project (nothing is stopped without
    /// one: stops live in the engine).
    pub running: bool,
    /// The pass stop lifted, or `null` when nothing was latched.
    #[serde(default)]
    pub lifted: Option<LatchedStop>,
}

/// `teapot resume`: lift a pass stop once the pass is valid again.
#[derive(Debug)]
pub struct ResumeCommand;

impl Command for ResumeCommand {
    type Args = NoArgs;
    type Output = Resumed;
    const SPEC: CommandSpec = CommandSpec::new(
        "resume",
        "Lift a pass stop once the pass file is valid again",
        "resume",
    )
    .about(
        "A pass stop (the pass revoked, unreadable, invalid or holding another approval) \
         holds until the pass is valid again and this command is run; no restart is needed. \
         It re-reads and re-checks the pass file and widens nothing: the pass the engine \
         started with still bounds every request. Refused with exit 4 and the reason while \
         the pass is still not valid; the stop stays. A stop at the end of the window cannot \
         be resumed, even if valid_until was moved later: start the engine again. Accepted \
         while the policy is locked. With nothing stopped it succeeds and changes nothing.",
    )
    .mutating()
    .offline()
    .examples(&[
        Example::new("Lift the stop", "teapot resume"),
        Example::new("As JSON", "teapot resume --json"),
    ])
    .workflow(&[
        Example::new("Why traffic stopped", "teapot proxy status --json"),
        Example::new(
            "After the owner lifted the revocation",
            "teapot resume --json",
        )
        .output(
            r#"{"resume":{"running":true,"lifted":{"reason":"pass-revoked",...}},"advice":[]}"#,
        ),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_work_json_exposes_unknown_physical_byte_count_explicitly() {
        let mut value = serde_json::to_value(CancelledWork {
            id: 3,
            kind: "send".to_owned(),
            label: "request".to_owned(),
            job: None,
            sent_before_stop: 0,
            sent_before_stop_known: false,
        })
        .expect("serialize cancelled work");
        assert_eq!(value["sent_before_stop"], 0);
        assert_eq!(value["sent_before_stop_known"], false);
        value
            .as_object_mut()
            .expect("cancelled work object")
            .remove("sent_before_stop_known");
        let old: CancelledWork = serde_json::from_value(value).expect("old stop JSON");
        assert!(
            !old.sent_before_stop_known,
            "mixed-version evidence degrades to unknown"
        );
    }
}
