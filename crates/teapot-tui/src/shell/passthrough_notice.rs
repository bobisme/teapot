//! Pass-through notices (bn-zir9; plan 4, "Pinned clients").
//!
//! When a client keeps rejecting teapot's certificate, the engine either
//! passes the host through without interception (out of scope, and only with
//! `proxy.auto-passthrough` on) or keeps intercepting it and records the
//! `ignore-hosts` command (in scope, on a pass destination that lists names,
//! or `proxy.auto-passthrough` off, the default). Either way a person in the TUI is
//! told: [`PassthroughNotices::new_in`] reads `health.passthrough.findings`
//! of the `proxy status` the shell already polls. A finding is told when its
//! host's code or `generation` differs from the ones last told for that
//! host. The engine gives a finding a new generation for each new state: a
//! new host, every change of code (back to an earlier one included), and a
//! switch made again after the engine's memory bound forgot the host. So
//! switched, then in scope, then switched again is told three times (the
//! third says "again", so it is a toast of its own). A host gone from the
//! findings is forgotten here too. A notice becomes a toast and the status
//! line, with the command.
//!
//! ```text
//! app.example.test is passed through without interception (proxy.auto-passthrough
//! is on): its client rejected teapot's certificate 3 times in a row - to keep it
//! so, run: teapot config set ...
//! ```
//!
//! A switch is an error toast (the host's traffic is no longer seen); a host
//! kept intercepted, or a client that may not trust the CA, is a warning.
//! Text from the reply is escaped by the toast.
//!
//! Owner: bn-zir9.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::toasts::Level;

/// Hosts remembered; past this the memory starts again (at worst a finding
/// is told twice). Only hosts in the last reply are kept, and the engine
/// keeps at most 1024 findings.
const MAX_HOSTS: usize = 2048;

/// The engine's code for a host switched to pass-through.
const SWITCHED: &str = "pinned-client-switched";

/// What was told about one host.
#[derive(Debug, Clone, Default)]
struct Told {
    /// The code last told.
    code: String,
    /// The engine's generation of the finding last told (0 when the reply
    /// has none).
    generation: u64,
    /// A switch was told before: a later one says "again".
    switched: bool,
}

/// What was last told for each host.
#[derive(Debug, Clone, Default)]
pub struct PassthroughNotices {
    told: BTreeMap<String, Told>,
}

impl PassthroughNotices {
    /// The notices for the findings in the `proxy status` result `status`
    /// whose code or generation differs from the ones last told for their
    /// host, oldest first, each with its toast level. Hosts with no finding
    /// in `status` are forgotten.
    pub fn new_in(&mut self, status: &Value) -> Vec<(Level, String)> {
        let Some(findings) = status
            .pointer("/health/passthrough/findings")
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        let present: BTreeSet<&str> = findings
            .iter()
            .filter_map(|f| f.get("host").and_then(Value::as_str))
            .collect();
        self.told.retain(|host, _| present.contains(host.as_str()));
        let mut out = Vec::new();
        // The engine lists the most recent first.
        for finding in findings.iter().rev() {
            let text = |key: &str| finding.get(key).and_then(Value::as_str).unwrap_or("");
            let (host, code, fix) = (text("host"), text("code"), text("fix"));
            if host.is_empty() || code.is_empty() {
                continue;
            }
            let generation = finding
                .get("generation")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if self
                .told
                .get(host)
                .is_some_and(|told| told.code == code && told.generation == generation)
            {
                continue;
            }
            if self.told.len() >= MAX_HOSTS && !self.told.contains_key(host) {
                self.told.clear();
            }
            let told = self.told.entry(host.to_owned()).or_default();
            let again = code == SWITCHED && told.switched;
            told.switched |= code == SWITCHED;
            code.clone_into(&mut told.code);
            told.generation = generation;
            let times = finding
                .get("rejected_in_a_row")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let level = if code == SWITCHED {
                Level::Error
            } else {
                Level::Warning
            };
            out.push((level, notice(host, code, fix, times, again)));
        }
        out
    }
}

fn notice(host: &str, code: &str, fix: &str, times: u64, again: bool) -> String {
    match code {
        SWITCHED => format!(
            "{host} is passed through without interception{} (proxy.auto-passthrough is on): its \
             client rejected teapot's certificate {times} times in a row - to keep it so, run: \
             {fix}",
            if again { " again" } else { "" }
        ),
        "pinned-client-not-switched" => format!(
            "{host}: its client rejects teapot's certificate; teapot keeps intercepting it \
             (proxy.auto-passthrough is off) - to pass it through, run: {fix}"
        ),
        "pinned-client-in-scope" => format!(
            "{host} is in scope, so teapot intercepts it and does not pass it through, though \
             its client rejects teapot's certificate - to pass it through, run: {fix}"
        ),
        "pinned-client-suggested" => format!(
            "{host}: its client rejects teapot's certificate; it is on a pass destination that \
             lists names, so it is not passed through - to pass it through, run: {fix}"
        ),
        "client-does-not-trust-ca" => format!(
            "{host}: its client rejects teapot's certificate; the teapot CA may not be \
             installed - run: {fix}"
        ),
        _ => format!("{host}: {code} - run: {fix}"),
    }
}
