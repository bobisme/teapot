//! How a crawl's session authenticates (bn-3pp4).
//!
//! A browser crawl authenticates two ways, and a session may use both:
//!
//! - **Cookies**: the session's jar for the seeds' origins goes into the
//!   browser before the first page (`cookies_for`, CDP `Network.setCookie`,
//!   bn-11yf). The browser then keeps its own cookies.
//! - **Extra headers** (a bearer token in `Authorization`): never given to
//!   the browser. The job's listener is bound `ListenerUse::Headers`
//!   (`crate::jobs::listener::listener_use`) and the session stage adds the
//!   headers to each request whose own destination is one of the session's
//!   origins. The value stays in the engine: it is in no browser flag, no
//!   profile file and no page, and a third-party host the page loads from
//!   never gets it.
//!
//! [`auth_of`] says which, in the crawl's mode, for `--dry-run` and the
//! result's `auth`; [`headers_used`] turns the listener's counts into the
//! result's `browser.session_headers`. Names and counts only, never a value.

use teapot_api::commands::crawl::{CrawlAuth, SessionHeadersUsed};
use teapot_core::discover::Url;
use teapot_core::session::{Session, SessionRef};

use super::cookies_for;
use crate::sessions::{ListenerHeaders, Sessions};

/// The crawl's mode, as far as authentication goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// `--mode http`: every request through the session sender.
    Http,
    /// `--mode browser`.
    Browser,
    /// No `--mode`: HTTP first, browser if the guess says so.
    Auto,
}

/// `using` of a session with no cookie and no header for the seeds.
pub const NOTHING: &str = "nothing";

/// The seeds whose origin is one of `session`'s (the headers go there).
fn header_seeds(session: &Session, seeds: &[Url]) -> u64 {
    if session.headers().is_empty() {
        return 0;
    }
    let covered = seeds.iter().filter(|url| {
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return false;
        };
        session.sends_credentials_to(url.scheme(), host, port)
    });
    u64::try_from(covered.count()).unwrap_or(u64::MAX)
}

fn browser_words(name: &str, cookies: u64, names: &str, origins: &str, header: bool) -> String {
    let cookie_words = (cookies > 0).then(|| {
        format!(
            "the browser starts with session {name}'s {cookies} cookie(s) for the seeds' \
             origins, set before the first page"
        )
    });
    let header_words = header.then(|| {
        format!(
            "the job's proxy listener adds {names} to each request for {origins} and to no \
             other origin; the browser never holds the value"
        )
    });
    match (cookie_words, header_words) {
        (Some(c), Some(h)) => format!("{c}; {h}"),
        (Some(c), None) => c,
        (None, Some(h)) => h,
        (None, None) => format!(
            "session {name} has no cookie and no header for the seeds, so a browser crawl \
             would not be authenticated"
        ),
    }
}

fn http_words(name: &str, cookies: u64, names: &str, origins: &str, has_headers: bool) -> String {
    let headers = if has_headers {
        format!("; {names} only toward {origins}")
    } else {
        String::new()
    };
    format!(
        "every request goes through the session sender as {name}, with its cookies by cookie \
         matching ({cookies} for the seeds){headers}"
    )
}

/// How `session` authenticates a crawl from `seeds` in `mode` (module
/// docs). Reads the session's names, origins and its cookies for the seeds
/// (counted); no value leaves this function.
#[must_use]
pub fn auth_of(
    sessions: &Sessions,
    session: Option<&SessionRef>,
    seeds: &[Url],
    mode: AuthMode,
) -> CrawlAuth {
    let name = match session {
        None => {
            return CrawlAuth {
                using: "none".to_owned(),
                how: "no session: the crawl sends no credential of a session".to_owned(),
                ..CrawlAuth::default()
            };
        }
        Some(SessionRef::Anon) => {
            return CrawlAuth {
                using: "anon".to_owned(),
                how: "anon: the crawl sends no cookie and no header of any session".to_owned(),
                ..CrawlAuth::default()
            };
        }
        Some(SessionRef::Named(name)) => name,
    };
    let cookies = u64::try_from(cookies_for(sessions, session, seeds).len()).unwrap_or(u64::MAX);
    let read = sessions.with(name, |s| {
        let headers: Vec<String> = s.headers().iter().map(|h| h.name().to_owned()).collect();
        let origins: Vec<String> = s.origins().iter().map(ToString::to_string).collect();
        (headers, origins, header_seeds(s, seeds))
    });
    let (headers, origins, header_seeds) = read.unwrap_or_default();
    let using = match (cookies > 0, header_seeds > 0) {
        (true, true) => "cookies-and-header",
        (true, false) => "cookies",
        (false, true) => "header",
        (false, false) => NOTHING,
    };
    let names = headers.join(", ");
    let at = origins.join(", ");
    let header = header_seeds > 0;
    let has_headers = !headers.is_empty() && !origins.is_empty();
    let name = name.as_str();
    let how = match mode {
        AuthMode::Browser => browser_words(name, cookies, &names, &at, header),
        AuthMode::Http => http_words(name, cookies, &names, &at, has_headers),
        AuthMode::Auto => format!(
            "{}; if the guess goes on in browser mode: {}",
            http_words(name, cookies, &names, &at, has_headers),
            browser_words(name, cookies, &names, &at, header)
        ),
    };
    CrawlAuth {
        using: using.to_owned(),
        cookies,
        headers,
        origins,
        header_seeds,
        how,
    }
}

/// The result's `browser.session_headers` from the listener's counts.
#[must_use]
pub fn headers_used(seen: &ListenerHeaders) -> SessionHeadersUsed {
    SessionHeadersUsed {
        names: seen.names.clone(),
        applied: seen.applied,
        replaced: seen.replaced,
        withheld: seen.withheld,
        refused: seen.refused,
        rejected_at: seen.rejected.as_ref().map(|r| r.url.clone()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use teapot_core::cookie::CookieRequest;
    use teapot_core::session::{ExtraHeader, OriginPattern, Secret, SessionName};

    use super::*;
    use crate::clock::Clock as _;

    const MARKER: &str = "Bearer MARKER-auth-of-5c1e";

    #[derive(Debug)]
    struct Fixed;

    impl crate::clock::Clock for Fixed {
        fn now_utc(&self) -> time::OffsetDateTime {
            time::macros::datetime!(2030-01-01 00:00 UTC)
        }

        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
    }

    fn sessions() -> Sessions {
        let clock: crate::clock::SharedClock = Arc::new(Fixed);
        let now = clock.now_utc();
        let sessions = Sessions::new(clock);
        let mut bearer = Session::new(SessionName::new("bearer").expect("name"), now);
        bearer
            .set_header(ExtraHeader::new("Authorization", Secret::new(MARKER)).expect("header"))
            .expect("set");
        bearer
            .set_origins(vec![
                OriginPattern::parse("http://127.0.0.1:8080").expect("origin"),
            ])
            .expect("origins");
        let mut jar = Session::new(SessionName::new("jar").expect("name"), now);
        let at = CookieRequest::new("http", b"127.0.0.1:8080", b"/").expect("request");
        jar.jar
            .set_cookie(b"sid=MARKER-cookie-5c1e; Path=/", &at, now)
            .expect("cookie");
        let empty = Session::new(SessionName::new("empty").expect("name"), now);
        sessions.load([bearer, jar, empty]);
        sessions
    }

    fn named(name: &str) -> SessionRef {
        SessionRef::parse(name).expect("name")
    }

    fn seed(text: &str) -> Vec<Url> {
        vec![Url::parse(text).expect("url")]
    }

    #[test]
    fn a_header_session_says_the_listener_adds_its_header_and_never_shows_the_value() {
        let s = sessions();
        let seeds = seed("http://127.0.0.1:8080/app/bearer");
        let auth = auth_of(&s, Some(&named("bearer")), &seeds, AuthMode::Browser);
        assert_eq!(auth.using, "header");
        assert_eq!(auth.headers, ["Authorization"]);
        assert_eq!(auth.origins, ["http://127.0.0.1:8080"]);
        assert_eq!(auth.header_seeds, 1);
        assert_eq!(auth.cookies, 0);
        assert!(
            auth.how.contains("proxy listener adds Authorization"),
            "{}",
            auth.how
        );
        assert!(auth.how.contains("never holds"), "{}", auth.how);
        let http = auth_of(&s, Some(&named("bearer")), &seeds, AuthMode::Http);
        assert!(http.how.contains("session sender"), "{}", http.how);
        let guessed = auth_of(&s, Some(&named("bearer")), &seeds, AuthMode::Auto);
        assert!(guessed.how.contains("if the guess goes on in browser mode"));
        for a in [&auth, &http, &guessed] {
            let text = format!("{a:?}");
            assert!(!text.contains("MARKER"), "{text}");
        }
    }

    #[test]
    fn another_scheme_or_port_is_not_the_sessions_origin() {
        let s = sessions();
        for other in [
            "https://127.0.0.1:8080/app/bearer",
            "http://127.0.0.1:8081/app/bearer",
            "http://localhost:8080/app/bearer",
        ] {
            let auth = auth_of(&s, Some(&named("bearer")), &seed(other), AuthMode::Browser);
            assert_eq!(auth.using, NOTHING, "{other}");
            assert_eq!(auth.header_seeds, 0, "{other}");
            assert!(
                auth.how.contains("would not be authenticated"),
                "{}",
                auth.how
            );
        }
    }

    #[test]
    fn cookies_none_and_anon_are_named() {
        let s = sessions();
        let seeds = seed("http://127.0.0.1:8080/");
        let jar = auth_of(&s, Some(&named("jar")), &seeds, AuthMode::Browser);
        assert_eq!((jar.using.as_str(), jar.cookies), ("cookies", 1));
        assert!(!format!("{jar:?}").contains("MARKER"));
        let empty = auth_of(&s, Some(&named("empty")), &seeds, AuthMode::Browser);
        assert_eq!(empty.using, NOTHING);
        assert_eq!(auth_of(&s, None, &seeds, AuthMode::Browser).using, "none");
        assert_eq!(
            auth_of(&s, Some(&SessionRef::Anon), &seeds, AuthMode::Http).using,
            "anon"
        );
    }
}
