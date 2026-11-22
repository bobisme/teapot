//! The session pipeline stage.
//!
//! `StageSlot::Session` (plan 6.5): session application first on requests
//! (before rules, Lua and intercept; the pass and scope checks run after
//! it, on the final request), session learning last on responses (after
//! the challenge tag, so a challenged response is never learned as
//! logged-out). Installed in `crate::pipeline::installed` under its slot.
//!
//! Only the flows of a job listener bound to a session
//! (`Sessions::bind_listener`, bn-241n) are touched: the main listener is
//! never bound, so relayed traffic passes through untouched, byte for
//! byte, whatever sessions exist (the lead decision, plan 6.5). With no
//! listener bound the stage takes no lock and reads nothing but one atomic
//! count. On a bound listener the stage applies the session to the request
//! in the headers phase as `SessionSend` does (cookies by cookie matching,
//! extra headers only where the session's origins allow, tag
//! `session-origin` when something was left off) and learns `Set-Cookie`s
//! in the response headers phase; [`ListenerUse::LearnOnly`] only learns.
//! A paused or removed session refuses the request (`session-paused`,
//! `session-unknown`). The flow's `session` and `job` columns of
//! job-listener flows are set by the job listener's capture path
//! (bn-241n), which knows both.
//!
//! Owner: bn-wef0 (M4, notes/m4-layout.md).

use teapot_core::session::{ORIGIN_REFUSAL, SessionRef};

use super::registry::{self, Binding, ListenerUse, Refusal, Sessions};
use crate::pipeline::stage::{LocalReply, RequestEdit, ResponseEdit, Stage, StageOutcome};

/// The session stage (module docs). `off()` where no session applies.
#[derive(Debug, Clone, Default)]
pub struct SessionStage {
    sessions: Option<Sessions>,
}

impl SessionStage {
    /// The stage over the engine's sessions.
    #[must_use]
    pub const fn new(sessions: Sessions) -> Self {
        Self {
            sessions: Some(sessions),
        }
    }

    /// A stage that never touches a flow (listeners and tests with no
    /// sessions).
    #[must_use]
    pub const fn off() -> Self {
        Self { sessions: None }
    }

    /// The sessions it reads.
    #[must_use]
    pub const fn sessions(&self) -> Option<&Sessions> {
        self.sessions.as_ref()
    }

    fn binding(&self, listener: Option<std::net::SocketAddr>) -> Option<(&Sessions, Binding)> {
        let sessions = self.sessions.as_ref()?;
        sessions.binding(listener).map(|b| (sessions, b))
    }
}

fn refused(code: &'static str, text: &str) -> StageOutcome {
    StageOutcome::Refuse(LocalReply::text(403, "Forbidden", text), code.to_owned())
}

impl Stage for SessionStage {
    fn name(&self) -> &'static str {
        "sessions"
    }

    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let Some((sessions, binding)) = self.binding(edit.facts().listener_addr) else {
            return StageOutcome::Continue;
        };
        if binding.use_ == ListenerUse::LearnOnly {
            return StageOutcome::Continue;
        }
        let name = match sessions.check(&binding.session) {
            Ok(Some(name)) => name,
            Ok(None) => {
                for name in sessions.anon_strips() {
                    edit.headers_mut().remove_all(name.as_bytes());
                }
                return StageOutcome::Continue;
            }
            Err(Refusal::Unknown) => {
                return refused(
                    "session-unknown",
                    "the session this listener sends as does not exist",
                );
            }
            Err(Refusal::Paused { .. }) => {
                return refused(
                    "session-paused",
                    "the session this listener sends as is paused",
                );
            }
        };
        let target = registry::target_of(edit.request()).to_vec();
        let destination = edit.destination().clone();
        let withheld = sessions.apply(&name, edit.headers_mut(), &target, &destination);
        if withheld.is_some_and(|w| !w.is_empty()) {
            edit.tag(ORIGIN_REFUSAL);
        }
        StageOutcome::Continue
    }

    fn response_headers(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let Some((sessions, binding)) = self.binding(edit.facts().listener_addr) else {
            return StageOutcome::Continue;
        };
        let SessionRef::Named(name) = &binding.session else {
            return StageOutcome::Continue;
        };
        if let Some(destination) = edit.destination() {
            let target = registry::target_of(edit.request()).to_vec();
            let destination = destination.clone();
            sessions.learn(name, &target, edit.response(), &destination);
            // bn-1143: CSRF tokens in the response head (no body here).
            super::csrf::learn(
                sessions,
                name,
                edit.request(),
                edit.response(),
                &[],
                &destination,
            );
            // bn-11yf: a document answer (a page the browser loads) is judged
            // with the session's logged-out rule; a challenged one never is.
            let challenged = edit
                .tags
                .iter()
                .any(|t| t == teapot_core::challenge::CHALLENGE_TAG);
            if is_document(edit.request())
                && !challenged
                && let Some(listener) = edit.facts().listener_addr
                && let Some(rule) = super::logged_out::judge_document(
                    sessions,
                    name,
                    edit.request(),
                    edit.response(),
                    edit.body_prefix(),
                    &destination,
                )
            {
                let url = shown_url(&destination, &target);
                sessions.listener_saw_logged_out(listener, &url, edit.response().status(), &rule);
            }
        }
        StageOutcome::Continue
    }
}

/// A request for a page (a navigation): `Sec-Fetch-Dest: document`, or,
/// without the `Sec-Fetch-*` headers, a `GET` that accepts HTML.
fn is_document(request: &teapot_core::flow::Request) -> bool {
    if let Some(dest) = request.headers.get(b"sec-fetch-dest") {
        return dest.eq_ignore_ascii_case(b"document");
    }
    request.method() == Some(b"GET")
        && request
            .headers
            .get(b"accept")
            .is_some_and(|a| a.windows(9).any(|w| w.eq_ignore_ascii_case(b"text/html")))
}

/// `scheme://host:port/target` of an answer, for the evidence.
fn shown_url(destination: &teapot_core::flow::Destination, target: &[u8]) -> String {
    let target = String::from_utf8_lossy(target);
    if target.starts_with('/') {
        format!(
            "{}://{}:{}{target}",
            destination.scheme.as_str(),
            destination.host,
            destination.port
        )
    } else {
        target.into_owned()
    }
}
