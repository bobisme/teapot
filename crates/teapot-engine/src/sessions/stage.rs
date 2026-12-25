//! The session pipeline stage.
//!
//! `StageSlot::Session` (plan 6.5): session application first on requests
//! (before rules, Lua and intercept), clearance application in the final
//! request hook after every edit and immediately before the pass/scope gate,
//! and session learning last on responses (after
//! the challenge tag, so a challenged response is never learned as
//! logged-out). Installed in `crate::pipeline::installed` under its slot.
//!
//! Only the flows of a job listener bound to a session
//! (`Sessions::bind_listener`, bn-241n) are touched: the main listener is
//! never bound, so the session stage makes no edits to its relayed traffic,
//! whatever sessions exist (the lead decision, plan 6.5). With no
//! listener bound the stage takes no lock and reads nothing but one atomic
//! count. On a bound listener the stage applies the session to the request
//! in the headers phase as `SessionSend` does (cookies by cookie matching,
//! extra headers only where the session's origins allow, tag
//! `session-origin` when something was left off) and learns `Set-Cookie`s
//! in the response headers phase; [`ListenerUse::LearnOnly`] only learns.
//! [`ListenerUse::Headers`] (bn-3pp4, the crawl browser of a session with
//! headers) learns and puts only the extra headers on requests to the
//! session's origins, asked per request: the browser's cookies are its own,
//! another origin's request is left as the page made it (tagged
//! `session-origin`), a header the page set under one of the names is
//! replaced and the flow tagged `session-header-replaced`, and after a
//! `401` to a request that carried them every later request to the
//! origins is refused (`session-header-rejected`).
//! A paused or removed session refuses the request (`session-paused`,
//! `session-unknown`). The flow's `session` and `job` columns of
//! job-listener flows are set by the job listener's capture path
//! (bn-241n), which knows both.
//!
//! Owner: bn-wef0 (M4, notes/m4-layout.md).

use teapot_core::session::{ORIGIN_REFUSAL, SessionName, SessionRef};

use super::registry::{
    self, Binding, HEADER_REPLACED_TAG, HeaderEdit, ListenerUse, Refusal, Sessions,
};
use crate::pipeline::stage::{LocalReply, RequestEdit, ResponseEdit, Stage, StageOutcome};

/// The session stage (module docs). `off()` where no session applies.
#[derive(Debug, Clone, Default)]
pub struct SessionStage {
    sessions: Option<Sessions>,
    clearances: Option<crate::clearance::Clearances>,
}

impl SessionStage {
    /// The stage over the engine's sessions.
    #[must_use]
    pub const fn new(sessions: Sessions) -> Self {
        Self {
            sessions: Some(sessions),
            clearances: None,
        }
    }

    /// A stage that never touches a flow (listeners and tests with no
    /// sessions).
    #[must_use]
    pub const fn off() -> Self {
        Self {
            sessions: None,
            clearances: None,
        }
    }

    /// The sessions it reads.
    #[must_use]
    pub const fn sessions(&self) -> Option<&Sessions> {
        self.sessions.as_ref()
    }

    /// Share project-wide clearance state with the bound job listeners.
    #[must_use]
    pub fn with_clearances(mut self, clearances: crate::clearance::Clearances) -> Self {
        self.clearances = Some(clearances);
        self
    }

    fn binding(&self, listener: Option<std::net::SocketAddr>) -> Option<(&Sessions, Binding)> {
        let sessions = self.sessions.as_ref()?;
        sessions.binding(listener).map(|b| (sessions, b))
    }
}

fn apply_clearance_final(
    clearances: Option<&crate::clearance::Clearances>,
    edit: &mut RequestEdit<'_>,
) -> StageOutcome {
    let Some(clearances) = clearances else {
        return StageOutcome::Continue;
    };
    if edit.destination() != edit.original_destination()
        && clearances.is_candidate(edit.original_destination())
    {
        let error = crate::clearance::ApplyError::DestinationChanged;
        return refused(error.code(), &error.to_string());
    }
    let destination = edit.destination().clone();
    match clearances.apply(&destination, edit.headers_mut()) {
        Ok(Some(applied)) => edit.mark_clearance(clearances.clone(), destination, applied),
        Ok(None) => {}
        Err(error) => return refused(error.code(), &error.to_string()),
    }
    StageOutcome::Continue
}

fn refused(code: &'static str, text: &str) -> StageOutcome {
    StageOutcome::Refuse(LocalReply::text(403, "Forbidden", text), code.to_owned())
}

/// bn-20g8: the tag a listener's request carries when its session has logged
/// in: `login-gen:<incarnation>:<generation>`.
const GENERATION_TAG: &str = "login-gen:";

/// bn-3pp4: the refusal code of a request to the session's origins after
/// the origin rejected the session's headers.
pub const HEADER_REJECTED: &str = "session-header-rejected";

/// bn-3pp4: [`ListenerUse::Headers`]: the session's extra headers on a
/// request to its origins, nothing else of the session (the client keeps
/// its cookies). Module docs of `registry` for the rules.
fn headers_only(
    sessions: &Sessions,
    name: &SessionName,
    edit: &mut RequestEdit<'_>,
) -> StageOutcome {
    let Some(listener) = edit.facts().listener_addr else {
        return StageOutcome::Continue;
    };
    let destination = edit.destination().clone();
    match sessions.apply_listener_headers(listener, name, edit.headers_mut(), &destination) {
        HeaderEdit::Applied { replaced } => {
            if replaced {
                edit.tag(HEADER_REPLACED_TAG);
            }
        }
        HeaderEdit::Withheld => edit.tag(ORIGIN_REFUSAL),
        HeaderEdit::Rejected => {
            return refused(
                HEADER_REJECTED,
                "the origin rejected this crawl's session header; nothing more is sent to it",
            );
        }
        HeaderEdit::Gone => {}
    }
    StageOutcome::Continue
}

impl Stage for SessionStage {
    fn name(&self) -> &'static str {
        "sessions"
    }

    fn credential_fields(&self, facts: &teapot_core::flow::ConnectionFacts) -> Vec<String> {
        self.binding(facts.listener_addr)
            .filter(|(_, binding)| binding.use_ != ListenerUse::LearnOnly)
            .map_or_else(Vec::new, |(sessions, _)| sessions.anon_strips())
    }

    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let Some((sessions, binding)) = self.binding(edit.facts().listener_addr) else {
            return StageOutcome::Continue;
        };
        // bn-20g8: the session's life and login generation the exchange went
        // with, kept on the flow so its answer teaches no token once the
        // session has moved on or been removed.
        if let SessionRef::Named(name) = &binding.session
            && let Some(at) = sessions.stamp_now(name)
        {
            edit.tag(&format!(
                "{GENERATION_TAG}{}:{}",
                at.incarnation, at.generation
            ));
        }
        if binding.use_ == ListenerUse::LearnOnly {
            return StageOutcome::Continue;
        }
        let name = match sessions.check(&binding.session) {
            // bn-3pp4: the crawl browser's listener adds only the headers.
            Ok(Some(name)) if binding.use_ == ListenerUse::Headers => {
                let outcome = headers_only(sessions, &name, edit);
                if outcome != StageOutcome::Continue {
                    return outcome;
                }
                return StageOutcome::Continue;
            }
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

    fn finalize_request(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        if self.binding(edit.facts().listener_addr).is_none() {
            return StageOutcome::Continue;
        }
        apply_clearance_final(self.clearances.as_ref(), edit)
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
            // bn-11yf: a document answer (a page the browser loads) is judged
            // with the session's logged-out rule; a challenged one never is.
            let challenged = edit
                .tags
                .iter()
                .any(|t| t == teapot_core::challenge::CHALLENGE_TAG);
            // bn-3pp4: a `401` to a request that carried the session's
            // headers: the origin rejected them; the listener sends nothing
            // more to the origins and the crawl ends.
            if binding.use_ == ListenerUse::Headers
                && edit.response().status() == Some(401)
                && let Some(listener) = edit.facts().listener_addr
                && sessions.listener_sends_headers_to(listener, name, &destination)
            {
                let url = shown_url(&destination, &target);
                sessions.listener_header_rejected(listener, &url, 401);
            }
            let mut judged_out = false;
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
                judged_out = true;
                let url = shown_url(&destination, &target);
                sessions.listener_saw_logged_out(listener, &url, edit.response().status(), &rule);
            }
            // bn-1143: CSRF tokens in the response head (no body here).
            // bn-20g8: never from an answer judged logged out.
            // A flow with no (or a garbled) tag teaches nothing.
            let sent_at = edit
                .tags
                .iter()
                .find_map(|t| t.strip_prefix(GENERATION_TAG))
                .and_then(|g| g.split_once(':'))
                .and_then(|(i, g)| {
                    Some(super::registry::Stamp {
                        incarnation: i.parse().ok()?,
                        generation: g.parse().ok()?,
                    })
                });
            if !judged_out && let Some(at) = sent_at {
                super::csrf::learn(
                    sessions,
                    name,
                    edit.request(),
                    edit.response(),
                    &[],
                    &destination,
                    at,
                );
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

/// bn-20g8: the job listener's token learning is one registry operation with
/// the generation check. A hook pauses between the answer and the storage,
/// and a login completes there (or the session is removed and made again):
/// nothing is learned.
#[cfg(test)]
mod generation_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use teapot_core::flow::{
        ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine, Response, Scheme,
        StatusLine, Timing, WireBytes,
    };
    use teapot_core::session::{OriginPattern, Session};

    use super::*;
    use crate::clock::SystemClock;
    use crate::pipeline::stage::SentBody;

    const LISTENER: &str = "127.0.0.1:9999";

    fn now() -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp(1_790_000_000).expect("time")
    }

    fn alice() -> Session {
        let mut s = Session::new(SessionName::new("alice").expect("name"), now());
        s.set_origins(vec![
            OriginPattern::parse("http://app.example.test").expect("origin"),
        ])
        .expect("origins");
        s
    }

    fn setup() -> (SessionStage, Sessions, SessionName) {
        let sessions = Sessions::new(SystemClock::shared());
        sessions.load([alice()]);
        let name = SessionName::new("alice").expect("name");
        sessions.bind_listener(
            LISTENER.parse().expect("addr"),
            SessionRef::Named(name.clone()),
            ListenerUse::LearnOnly,
        );
        (SessionStage::new(sessions.clone()), sessions, name)
    }

    fn request() -> Request {
        let mut headers = Headers::default();
        headers.push("Host", "app.example.test");
        Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from("/app/profile"),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(Vec::new()),
            anomalies: Vec::new(),
            timing: Timing::starting(now()),
        }
    }

    fn response() -> Response {
        let mut headers = Headers::default();
        headers.push("X-CSRF-Token", "csrf-from-the-answer");
        Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: WireBytes::from("OK"),
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(Vec::new()),
            anomalies: Vec::new(),
            timing: Timing::starting(now()),
        }
    }

    /// One exchange through the stage: the request phase, then `between`
    /// (what happens while the answer is on its way), then the response
    /// phase. The tags the request phase left are the flow's.
    fn exchange(
        stage: &SessionStage,
        hook: Option<Arc<dyn Fn() + Send + Sync>>,
        sessions: &Sessions,
    ) {
        let facts = ConnectionFacts {
            listener_addr: Some(LISTENER.parse().expect("addr")),
            ..ConnectionFacts::default()
        };
        let destination = Destination {
            scheme: Scheme::Http,
            host: "app.example.test".to_owned(),
            port: 80,
        };
        let mut req = request();
        let mut tags = Vec::new();
        let mut at = destination.clone();
        let mut edit = RequestEdit {
            request: &mut req,
            body: None,
            destination: &mut at,
            original: &destination,
            tags: &mut tags,
            stream: None,
            facts: &facts,
            clearance: None,
        };
        assert_eq!(stage.request_headers(&mut edit), StageOutcome::Continue);
        sessions.set_before_learn_hook(hook);
        let mut res = response();
        let mut edit = ResponseEdit {
            request: &req,
            request_body: SentBody::Absent,
            response: &mut res,
            body: None,
            tags: &mut tags,
            stream: None,
            facts: &facts,
            destination: Some(&destination),
            prefix: None,
            challenge: None,
            provenance: teapot_core::flow::Provenance::Relayed,
        };
        assert_eq!(stage.response_headers(&mut edit), StageOutcome::Continue);
    }

    fn holds_token(sessions: &Sessions, name: &SessionName) -> bool {
        sessions
            .with(name, |s| s.csrf.fresh("csrftoken").is_some())
            .expect("alice")
    }

    /// bn-irhh0: a listener's evidence URL is recorded whole and then cut.
    /// A password longer than the cut, with its `@` past it, is masked, not
    /// kept as the start of a URL the later recording cannot read.
    #[test]
    fn a_listener_url_is_recorded_before_it_is_cut() {
        let sessions = Sessions::new(SystemClock::shared());
        sessions.load([alice()]);
        let listener = LISTENER.parse().expect("addr");
        sessions.bind_listener(
            listener,
            SessionRef::Named(SessionName::new("alice").expect("name")),
            ListenerUse::Headers,
        );
        let secret = "S3cr".repeat(200);
        let url = format!("http://alice:{secret}@app.example.test/app");
        sessions.listener_header_rejected(listener, &url, 401);
        sessions.listener_saw_logged_out(listener, &url, Some(200), "r");
        let rejected = sessions
            .listener_headers(listener)
            .and_then(|h| h.rejected)
            .expect("rejected")
            .url;
        let logged_out = sessions.listener_logged_out(listener).expect("seen").url;
        for kept in [rejected, logged_out] {
            let shown = teapot_api::registry::url_for_record(&kept);
            assert!(!shown.contains("S3crS3cr"), "{shown}");
            assert!(kept.len() <= 512, "{}", kept.len());
        }
    }

    #[test]
    fn an_answer_is_learned_when_nothing_moved() {
        let (stage, sessions, name) = setup();
        exchange(&stage, None, &sessions);
        assert!(holds_token(&sessions, &name));
    }

    #[test]
    fn a_login_completing_before_the_storage_means_nothing_is_learned() {
        let (stage, sessions, name) = setup();
        let (s, n) = (sessions.clone(), name.clone());
        let fired = Arc::new(AtomicBool::new(false));
        let f = Arc::clone(&fired);
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            f.store(true, Ordering::SeqCst);
            assert!(s.login_completed(&n, 1));
        });
        exchange(&stage, Some(hook), &sessions);
        assert!(fired.load(Ordering::SeqCst), "the pause was reached");
        assert!(
            !holds_token(&sessions, &name),
            "the old answer taught nothing"
        );
    }

    #[test]
    fn an_answer_of_a_removed_and_recreated_session_is_not_learned() {
        let (stage, sessions, name) = setup();
        let s = sessions.clone();
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            assert!(s.remove(&alice().name));
            s.insert(alice());
        });
        exchange(&stage, Some(hook), &sessions);
        assert!(!holds_token(&sessions, &name));
    }

    /// A store row the engine reads again (`invalidate`).
    struct Row(std::sync::Mutex<Option<Session>>);

    impl super::super::Persist for Row {
        fn save(&self, _: &Session, _: bool) -> Result<bool, String> {
            Ok(true)
        }
        fn learned(
            &self,
            _: &SessionName,
            _: &[super::super::JarChange],
            _: Option<time::OffsetDateTime>,
        ) -> Result<bool, String> {
            Ok(true)
        }
        fn remove(&self, _: &SessionName) -> Result<(), String> {
            Ok(())
        }
        fn load(&self, _: &SessionName) -> Result<Option<Session>, String> {
            Ok(self.0.lock().expect("row").clone())
        }
        fn default_session(&self) -> Result<Option<SessionRef>, String> {
            Ok(None)
        }
    }

    fn with_row(sessions: &Sessions, name: &SessionName, edit: impl FnOnce(&mut Session)) {
        let mut row = sessions.with(name, Clone::clone).expect("alice");
        edit(&mut row);
        sessions.persist_with(Arc::new(Row(std::sync::Mutex::new(Some(row)))));
    }

    fn new_key(session: &mut Session) {
        session
            .set_header(
                teapot_core::session::ExtraHeader::new(
                    "X-Api-Key",
                    teapot_core::session::Secret::new("k2"),
                )
                .expect("header"),
            )
            .expect("set");
    }

    /// bn-20g8: a header-session replacement from outside (capture
    /// `--replace`, an edit) is a new life: an answer on its way across it
    /// teaches nothing.
    #[test]
    fn listener_traffic_across_a_replacement_learns_nothing() {
        let (stage, sessions, name) = setup();
        with_row(&sessions, &name, new_key);
        let (s, n) = (sessions.clone(), name.clone());
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || s.invalidate(Some(&n)));
        exchange(&stage, Some(hook), &sessions);
        assert!(!holds_token(&sessions, &name));
        // The replacement is in force, and the next exchange learns again.
        exchange(&stage, None, &sessions);
        assert!(holds_token(&sessions, &name));
    }

    /// bn-20g8: tokens held before a replacement are spent by it.
    #[test]
    fn a_replacement_spends_every_token_and_discards_unsaved_ones() {
        let (stage, sessions, name) = setup();
        exchange(&stage, None, &sessions);
        assert!(holds_token(&sessions, &name), "learned, not written yet");
        with_row(&sessions, &name, |row| {
            new_key(row);
            row.csrf = teapot_core::session::CsrfState::default();
        });
        sessions.invalidate(Some(&name));
        assert!(!holds_token(&sessions, &name), "not merged back fresh");
    }

    /// bn-20g8: the engine's own cookie learning is not a replacement: the
    /// row read again has the credentials the engine wrote, and the tokens
    /// stay fresh (no extra fetch).
    #[test]
    fn the_engines_own_cookie_learning_spends_no_token() {
        let (stage, sessions, name) = setup();
        exchange(&stage, None, &sessions);
        // The row, as the engine last wrote it: no cookie yet.
        with_row(&sessions, &name, |_| {});
        let mut headers = Headers::default();
        headers.push("Set-Cookie", "sid=1; Path=/");
        let mut cookie = response();
        cookie.headers = headers;
        let destination = Destination {
            scheme: Scheme::Http,
            host: "app.example.test".to_owned(),
            port: 80,
        };
        let report = sessions.learn(&name, b"/app/login", &cookie, &destination);
        assert_eq!(report.stored, 1, "the cookie was learned, not written");
        sessions.invalidate(Some(&name));
        assert!(holds_token(&sessions, &name), "nothing was spent");
        assert_eq!(
            sessions.with(&name, |s| s.jar.iter().count()),
            Some(1),
            "and the learned cookie is kept"
        );
    }
}
