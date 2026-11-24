//! The intercept stage: match the intercept rules (in memory, bn-3nu), hold the
//! flow in state `intercepted` with the client connection open.
//!
//! [`InterceptStage`] reads the settings in force ([`super::Intercept`]) and
//! the scope once per phase. In a body phase it evaluates each rule of that
//! direction, in file order, on the flow as it entered the stage (body
//! included, `in:scope` answered from the scope); the first that matches
//! tags the flow `intercept:<name>` and answers `StageOutcome::Hold`, and the
//! driver does the rest (`queue` module docs).
//!
//! Only buffered messages are paused: the stage asks for whole bodies while
//! some rule acts on that direction. A body streamed anyway (over the buffer
//! limit, `Expect: 100-continue`, `text/event-stream`) is not paused; when a
//! rule matches its head the flow is tagged [`super::SKIPPED_TAG`]
//! (plan 12). The stage never edits a message itself.
//!
//! Owner: bn-1he.

use teapot_core::filter::eval::{ScopedContext, Scratch};
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Origin, Provenance,
    Request, Response,
};

use super::queue::{Hold, with_body};
use super::{Compiled, Intercept, InterceptSet, SKIPPED_TAG};
use crate::pipeline::stage::{RequestEdit, ResponseEdit, Stage, StageOutcome};

/// The intercept rules as a pipeline stage (module docs). Cheap to clone.
#[derive(Debug, Clone)]
pub struct InterceptStage {
    intercept: Intercept,
    /// Answers `noise:` in intercept filters (bn-272e); none reads the
    /// flow's own.
    noise: Option<std::sync::Arc<dyn teapot_core::noise::NoiseSource>>,
}

impl InterceptStage {
    /// The stage over `intercept`'s rules and queue.
    #[must_use]
    pub const fn new(intercept: Intercept) -> Self {
        Self {
            intercept,
            noise: None,
        }
    }

    /// Answers `noise:` and `is:noise` in intercept filters with `noise`
    /// (bn-272e).
    #[must_use]
    pub fn with_noise(
        mut self,
        noise: std::sync::Arc<dyn teapot_core::noise::NoiseSource>,
    ) -> Self {
        self.noise = Some(noise);
        self
    }

    /// The first rule of `rules` that matches `view`.
    fn first_match<'a>(&self, rules: &'a [Compiled], view: &Flow) -> Option<&'a Compiled> {
        if rules.is_empty() {
            return None;
        }
        let scope = self.intercept.scope().current();
        let noise = crate::noise::FlowNoise(self.noise.as_deref());
        let ctx = ScopedContext::new(&scope, &noise);
        let mut scratch = Scratch::new();
        rules
            .iter()
            .find(|rule| rule.matcher.matches_with(&mut scratch, view, &ctx))
    }

    fn hold(&self, set: &InterceptSet, rule: &Compiled) -> StageOutcome {
        StageOutcome::Hold(Hold {
            queue: self.intercept.queue().clone(),
            rule: rule.name.clone(),
            timeout: set.timeout,
            on_timeout: set.on_timeout,
        })
    }
}

impl Stage for InterceptStage {
    fn name(&self) -> &'static str {
        "intercept"
    }

    fn wants_request_body(&self) -> bool {
        !self.intercept.current().request.is_empty()
    }

    fn wants_response_body(&self) -> bool {
        !self.intercept.current().response.is_empty()
    }

    fn request_body(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let set = self.intercept.current();
        let view = flow_view(
            with_body(edit.request(), edit.body().flatten()),
            None,
            Some(edit.destination()),
            edit.facts(),
        );
        let Some(rule) = self.first_match(&set.request, &view) else {
            return StageOutcome::Continue;
        };
        edit.tag(&rule.tag);
        self.hold(&set, rule)
    }

    fn response_body(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let set = self.intercept.current();
        let mut response = edit.response().clone();
        response.body = edit
            .body()
            .flatten()
            .map(|b| teapot_core::flow::Body::complete_bytes(b.to_vec()));
        let view = flow_view(
            edit.request().clone(),
            Some(response),
            edit.destination(),
            edit.facts(),
        );
        let Some(rule) = self.first_match(&set.response, &view) else {
            return StageOutcome::Continue;
        };
        edit.tag(&rule.tag);
        self.hold(&set, rule)
    }

    fn request_streamed(&self, edit: &RequestEdit<'_>) -> Option<String> {
        let set = self.intercept.current();
        let view = flow_view(
            edit.request().clone(),
            None,
            Some(edit.destination()),
            edit.facts(),
        );
        self.first_match(&set.request, &view)
            .map(|_| SKIPPED_TAG.to_owned())
    }

    fn response_streamed(&self, edit: &ResponseEdit<'_>) -> Option<String> {
        let set = self.intercept.current();
        let view = flow_view(
            edit.request().clone(),
            Some(edit.response().clone()),
            edit.destination(),
            edit.facts(),
        );
        self.first_match(&set.response, &view)
            .map(|_| SKIPPED_TAG.to_owned())
    }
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
