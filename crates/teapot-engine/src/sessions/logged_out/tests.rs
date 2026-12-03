//! bn-39fr: the real judge binds a generated 401 rule to the origin it was
//! proved at, by the hop's own destination.

use teapot_core::flow::{
    Headers, HttpVersion, Request, RequestLine, StatusLine, Timing, WireBytes,
};
use teapot_core::session::logged_out::{destination_of_url, exact_page_rule};
use teapot_core::session::{LoggedOutRule, OriginPattern, Session};
use time::macros::datetime;

use super::*;
use crate::clock::SystemClock;

fn request(method: &str, target: &str) -> Request {
    Request {
        line: Some(RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::Http11,
        }),
        headers: Headers::new(),
        body: None,
        trailers: None,
        raw_head: WireBytes::from(&b""[..]),
        anomalies: vec![],
        timing: Timing::starting(datetime!(2026-12-01 10:00:00 UTC)),
    }
}

fn response(status: u16) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "".into(),
        }),
        headers: Headers::new(),
        body: None,
        trailers: None,
        raw_head: "".into(),
        anomalies: vec![],
        timing: Timing::starting(datetime!(2026-12-01 10:00:00 UTC)),
    }
}

/// A session with the rule generated for `/account` proved at `proved`,
/// and the origins `origins`.
fn world(proved: &str, origins: &[&str]) -> (Sessions, SessionName) {
    let sessions = Sessions::new(SystemClock::shared());
    let name = SessionName::new("alice").expect("name");
    let mut session = Session::new(name.clone(), datetime!(2026-12-01 10:00:00 UTC));
    let origin = destination_of_url(proved).expect("origin");
    session.logged_out =
        Some(LoggedOutRule::new(&exact_page_rule("/account", &origin)).expect("rule"));
    session
        .set_origins(
            origins
                .iter()
                .map(|o| OriginPattern::parse(o).expect(o))
                .collect(),
        )
        .expect("origins");
    sessions.insert(session);
    (sessions, name)
}

/// Judges one hop: `method target` sent to `at`, answered `status`.
fn hop(
    (sessions, name): &(Sessions, SessionName),
    method: &str,
    at: &str,
    target: &str,
    status: u16,
) -> Option<String> {
    let request = request(method, target);
    let response = response(status);
    let destination = destination_of_url(at).expect(at);
    judge(
        sessions,
        name,
        &HopAnswer {
            request: &request,
            response: &response,
            body: b"",
            has_body: false,
            destination: &destination,
            flow: None,
            blocked: false,
        },
    )
}

#[test]
fn a_generated_401_rule_matches_only_at_the_origin_it_was_proved_at() {
    let w = world(
        "https://a.example/",
        &["https://a.example", "https://b.example"],
    );
    // The proved origin is logged out.
    assert!(hop(&w, "GET", "https://a.example/", "/account", 401).is_some());
    // The same method and path at another allowed origin is not.
    assert!(hop(&w, "GET", "https://b.example/", "/account", 401).is_none());
    // Nor another scheme, port or method at the proved host.
    assert!(hop(&w, "GET", "http://a.example/", "/account", 401).is_none());
    assert!(hop(&w, "GET", "https://a.example:8443/", "/account", 401).is_none());
    assert!(hop(&w, "POST", "https://a.example/", "/account", 401).is_none());
    // The proved origin still is, after the others.
    assert!(hop(&w, "GET", "https://a.example/", "/account", 401).is_some());
}

#[test]
fn a_wildcard_session_does_not_carry_the_proof_to_a_sibling_subdomain() {
    let w = world("https://a.example.test/", &["https://*.example.test"]);
    assert!(hop(&w, "GET", "https://a.example.test/", "/account", 401).is_some());
    assert!(hop(&w, "GET", "https://b.example.test/", "/account", 401).is_none());
    assert!(hop(&w, "GET", "https://x.a.example.test/", "/account", 401).is_none());
}

#[test]
fn a_redirect_hop_is_judged_at_its_own_destination() {
    let w = world(
        "https://a.example/",
        &["https://a.example", "https://b.example"],
    );
    // A request at A is redirected to B, which answers 401 on the same
    // path: the first hop is a 302 at A, the second a 401 at B.
    assert!(hop(&w, "GET", "https://a.example/", "/start", 302).is_none());
    assert!(hop(&w, "GET", "https://b.example/", "/account", 401).is_none());
    // The reverse: a hop that lands back at A and is answered 401 is.
    assert!(hop(&w, "GET", "https://a.example/", "/account", 401).is_some());
}
