//! The rules stage: headers-phase rules (`set-header`, `block`, `map-remote`,
//! `map-local`) and buffered body rules (`replace`); streamed bodies skip body
//! rules and say so.
//!
//! [`RulesStage`] reads the rule set in force ([`super::Rules`]) and the scope
//! in force (`gate::scope::ScopeSnapshot`) once per phase. For each rule of
//! that phase, in order, it evaluates the filter (the implicit `in:scope`
//! when there is none) on a view of the flow as it entered the phase, with
//! `in:scope` answered from the scope; a match tags the flow `rule:<name>`
//! and runs the rule.
//!
//! # Edits to requests and scope
//!
//! After a rule edits a request (`map-remote`, `set-header`, `replace`), the
//! edited request is checked as originated traffic
//! (`gate::scope::check_originated`: spelling, then scope, on every wire
//! name, the destination and the path). Out of scope, the client gets the
//! local `403` naming the rule, the host and the `teapot scope add` that
//! fixes it; the flow is tagged [`RULE_REFUSED_TAG`], kept in state `error` with
//! `refused (<reason>)` as a gate refusal is (bn-1vub), and nothing is sent.
//! The gate runs the same check again at write time (and the pass check,
//! which this stage cannot make: the pass's address check needs the
//! resolved address). What is checked is what would be sent, so a
//! `map-remote` from an out-of-scope host to an in-scope one is allowed: the
//! out-of-scope host is never contacted. Once the request's destination was
//! moved (by this rule or an earlier one), it is judged as it will be sent,
//! without the client tunnel's `CONNECT` authority and server name, as the
//! gate judges it (`gate::pipeline::judged_facts`, bn-etr1).
//!
//! A header rule that changes `Host` moves the destination with it
//! (`map_remote::host_destination`): a destination change, one unit
//! (`notes/m2-rules.md`).
//!
//! # Streamed bodies
//!
//! The stage asks for whole bodies only while some `replace` rule acts on
//! that direction ([`Stage::wants_request_body`]). A body streamed anyway
//! (over the buffer limit, `Expect: 100-continue`, `text/event-stream`) is
//! never seen by `replace`; the pipeline tags the flow
//! `body-stages-skipped`. `set-header` runs in the headers phase, so it
//! applies to streamed messages too.
//!
//! Owner: bn-g4f.

use std::sync::Arc;

use teapot_core::filter::eval::{ScopedContext, Scratch};
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, Origin,
    Provenance, Request, Response,
};
use teapot_store::config::rules::Target;

use super::map_local::{Disk, LocalFiles};
use super::replace::{Applied, MAX_OUTPUT, is_encoded};
use super::{Action, Compiled, Rules, map_remote};
use crate::gate::Refusal;
use crate::gate::pipeline::judged_facts;
use crate::gate::scope::{ScopeSnapshot, check_originated};
use crate::pipeline::stage::{LocalReply, RequestEdit, ResponseEdit, Stage, StageOutcome};
use crate::relay::local_reply::{self, Problem};

/// Tag on a flow whose request a rule would have edited out of scope: the
/// local `403` answered it and nothing was sent.
pub const RULE_REFUSED_TAG: &str = "rule-refused";

/// The code of a `block` rule's `403`.
pub const BLOCKED_BY_RULE: &str = "blocked-by-rule";

/// The rules as a pipeline stage (module docs). Cheap to clone.
#[derive(Clone)]
pub struct RulesStage {
    rules: Rules,
    scope: ScopeSnapshot,
    files: Arc<dyn LocalFiles>,
    /// Answers `noise:` in rule filters (bn-272e); none reads the flow's own.
    noise: Option<Arc<dyn teapot_core::noise::NoiseSource>>,
}

impl std::fmt::Debug for RulesStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RulesStage")
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

impl RulesStage {
    /// The stage over `rules`, checking edits against `scope` (the gate's
    /// snapshot, `Gate::scope`), reading `map-local` files from the disk.
    #[must_use]
    pub fn new(rules: Rules, scope: ScopeSnapshot) -> Self {
        Self {
            rules,
            scope,
            files: Arc::new(Disk),
            noise: None,
        }
    }

    /// The same stage reading `map-local` files through `files` (tests).
    #[must_use]
    pub fn with_files(mut self, files: Arc<dyn LocalFiles>) -> Self {
        self.files = files;
        self
    }

    /// Answers `noise:` and `is:noise` in rule filters with `noise` (bn-272e).
    #[must_use]
    pub fn with_noise(mut self, noise: Arc<dyn teapot_core::noise::NoiseSource>) -> Self {
        self.noise = Some(noise);
        self
    }

    /// The rule set it reads.
    #[must_use]
    pub const fn rules(&self) -> &Rules {
        &self.rules
    }

    fn on_request(&self, rules: &[Compiled], edit: &mut RequestEdit<'_>) -> StageOutcome {
        if rules.is_empty() {
            return StageOutcome::Continue;
        }
        let scope = self.scope.current();
        let view = flow_view(
            message_with(edit.request(), edit.body().flatten()),
            None,
            Some(edit.destination()),
            edit.facts(),
        );
        let noise = crate::noise::FlowNoise(self.noise.as_deref());
        let ctx = ScopedContext::new(&scope, &noise);
        let mut scratch = Scratch::new();
        for rule in rules {
            if !rule.matcher.matches_with(&mut scratch, &view, &ctx) {
                continue;
            }
            edit.tag(&rule.tag);
            match &rule.action {
                Action::Block => return StageOutcome::Reply(block_reply(&rule.name)),
                Action::MapLocal(local) => {
                    return StageOutcome::Reply(local.reply(&*self.files, &rule.name));
                }
                _ => {}
            }
            if !edit_request(rule, edit) {
                continue;
            }
            let facts = judged_facts(edit.facts(), edit.destination_moved());
            if let Err(refusal) =
                check_originated(&scope, edit.request(), &facts, edit.destination())
            {
                edit.tag(RULE_REFUSED_TAG);
                let text = format!("refused ({}): {}", refusal.code(), refusal.message);
                return StageOutcome::Refuse(refuse_edit(&rule.name, &refusal), text);
            }
        }
        StageOutcome::Continue
    }

    fn on_response(&self, rules: &[Compiled], edit: &mut ResponseEdit<'_>) -> StageOutcome {
        if rules.is_empty() {
            return StageOutcome::Continue;
        }
        let scope = self.scope.current();
        let view = flow_view(
            edit.request().clone(),
            Some(message_with(edit.response(), edit.body().flatten())),
            edit.destination(),
            edit.facts(),
        );
        let noise = crate::noise::FlowNoise(self.noise.as_deref());
        let ctx = ScopedContext::new(&scope, &noise);
        let mut scratch = Scratch::new();
        for rule in rules {
            if !rule.matcher.matches_with(&mut scratch, &view, &ctx) {
                continue;
            }
            edit.tag(&rule.tag);
            match &rule.action {
                Action::SetHeader { name, value } => {
                    set_header(edit.headers_mut(), name, value.as_ref());
                }
                Action::Replace {
                    target: Target::Headers,
                    replace,
                } => {
                    replace.apply_headers(edit.headers_mut());
                }
                Action::Replace {
                    target: Target::Body,
                    replace,
                } => {
                    if is_encoded(&edit.response().headers) {
                        edit.tag(&skipped_tag(&rule.name));
                        continue;
                    }
                    let mut tags = Vec::new();
                    if let Some(body) = edit.body_mut() {
                        replace_body(body, replace, &rule.name, &mut tags);
                    }
                    for tag in tags {
                        edit.tag(&tag);
                    }
                }
                // Request-only kinds are never in a response list.
                Action::Block | Action::MapRemote(_) | Action::MapLocal(_) => {}
            }
        }
        StageOutcome::Continue
    }
}

impl Stage for RulesStage {
    fn name(&self) -> &'static str {
        "rules"
    }

    fn wants_request_body(&self) -> bool {
        !self.rules.current().request_body.is_empty()
    }

    fn wants_response_body(&self) -> bool {
        !self.rules.current().response_body.is_empty()
    }

    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let set = self.rules.current();
        self.on_request(&set.request_head, edit)
    }

    fn request_body(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let set = self.rules.current();
        self.on_request(&set.request_body, edit)
    }

    fn response_headers(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let set = self.rules.current();
        self.on_response(&set.response_head, edit)
    }

    fn response_body(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let set = self.rules.current();
        self.on_response(&set.response_body, edit)
    }
}

/// Runs an editing rule on the request; true when it changed the request
/// (which must then be checked as originated traffic).
fn edit_request(rule: &Compiled, edit: &mut RequestEdit<'_>) -> bool {
    if !rule.action.edits() {
        return false;
    }
    let before = (
        edit.request().line.clone(),
        edit.request().headers.clone(),
        edit.destination().clone(),
    );
    let mut body_changed = false;
    match &rule.action {
        Action::MapRemote(to) => map_remote::apply(edit, to),
        Action::SetHeader { name, value } => set_header(edit.headers_mut(), name, value.as_ref()),
        Action::Replace {
            target: Target::Headers,
            replace,
        } => {
            replace.apply_headers(edit.headers_mut());
        }
        Action::Replace {
            target: Target::Body,
            replace,
        } => {
            if is_encoded(&edit.request().headers) {
                edit.tag(&skipped_tag(&rule.name));
                return false;
            }
            let mut tags = Vec::new();
            if let Some(body) = edit.body_mut() {
                body_changed = replace_body(body, replace, &rule.name, &mut tags);
            }
            for tag in tags {
                edit.tag(&tag);
            }
        }
        Action::Block | Action::MapLocal(_) => {}
    }
    if !matches!(rule.action, Action::MapRemote(_)) {
        follow_host(edit, before.1.get(b"host"));
    }
    body_changed
        || before.0 != edit.request().line
        || before.1 != edit.request().headers
        || before.2 != *edit.destination()
}

/// A header rule that changed `Host` sends the request where the new `Host`
/// says (module docs).
fn follow_host(edit: &mut RequestEdit<'_>, before: Option<&[u8]>) {
    let after = edit.request().headers.get(b"host");
    if after == before {
        return;
    }
    let Some(after) = after else { return };
    if let Some(destination) = map_remote::host_destination(after, edit.destination().scheme)
        && destination != *edit.destination()
    {
        edit.set_destination(destination);
    }
}

fn set_header(headers: &mut Headers, name: &[u8], value: Option<&Vec<u8>>) {
    match value {
        Some(value) => headers.set(name, value.clone()),
        None => {
            headers.remove_all(name);
        }
    }
}

/// Replaces in a buffered body; true when it changed.
fn replace_body(
    body: &mut Option<Vec<u8>>,
    replace: &super::replace::Replace,
    rule: &str,
    tags: &mut Vec<String>,
) -> bool {
    let Some(bytes) = body.as_deref() else {
        return false;
    };
    match replace.apply(bytes, MAX_OUTPUT) {
        Applied::Changed(new) => {
            *body = Some(new);
            true
        }
        Applied::TooLarge => {
            tags.push(skipped_tag(rule));
            false
        }
        Applied::Unchanged => false,
    }
}

fn skipped_tag(rule: &str) -> String {
    format!("rule-skipped:{rule}")
}

/// The `403` of a `block` rule.
fn block_reply(rule: &str) -> LocalReply {
    let message = format!("rule `{rule}` blocks this request; nothing was sent");
    local_reply::reply(
        403,
        "Forbidden",
        &Problem {
            code: BLOCKED_BY_RULE,
            message: &message,
            fix: Some("remove the rule, or set `enabled = false` on it in config.toml"),
        },
    )
}

/// The `403` for a rule's edit out of scope: the rule, then the scope
/// refusal (which names the host), and its `teapot scope add` fix.
fn refuse_edit(rule: &str, refusal: &Refusal) -> LocalReply {
    let message = format!("rule `{rule}` changed this request: {}", refusal.message);
    local_reply::reply(
        403,
        "Forbidden",
        &Problem {
            code: refusal.code(),
            message: &message,
            fix: refusal
                .fix
                .as_ref()
                .map(teapot_api::registry::CommandLine::as_str),
        },
    )
}

/// The trait for the two message types a view is built from.
trait WithBody: Clone {
    fn set_body(&mut self, body: Option<Body>);
}

impl WithBody for Request {
    fn set_body(&mut self, body: Option<Body>) {
        self.body = body;
    }
}

impl WithBody for Response {
    fn set_body(&mut self, body: Option<Body>) {
        self.body = body;
    }
}

/// A copy of `message` with the phase's body (none in a headers phase).
fn message_with<M: WithBody>(message: &M, body: Option<&[u8]>) -> M {
    let mut copy = message.clone();
    copy.set_body(body.map(|b| Body::complete_bytes(b.to_vec())));
    copy
}

/// The flow as a filter sees it in a phase.
fn flow_view(
    request: Request,
    response: Option<Response>,
    destination: Option<&Destination>,
    facts: &ConnectionFacts,
) -> Flow {
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Live,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: destination.cloned(),
        connection: facts.clone(),
        request,
        request_sent: None,
        response,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}
