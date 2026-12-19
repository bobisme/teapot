//! Deterministic, loopback-only bot-protection fixtures (bn-1h64).
//!
//! These pages imitate only the response markers the M4 classifier knows. They
//! do not contain vendor code, solve an external challenge, or activate any
//! production behavior. The public fixture key, fixed test clock and synthetic
//! cookies are deliberately useless outside this process.
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/challenge/clearance` | JavaScript interstitial until a host-, User-Agent-, ClientHello- and expiry-bound synthetic clearance cookie is returned |
//! | `GET /app/challenge/fingerprint` | Akamai-shaped challenge unless the accepted TLS ClientHello has the bounded browser-like fixture shape |
//! | `GET /app/challenge/rechallenge` | Accepts the clearance attempt, then challenges again so a caller proves it never loops |
//! | `GET /app/_protection` | Test-only: show the three fixture switches |
//! | `POST /app/_protection` | Test-only: turn one fixture (or all) on or off |

use std::fmt::Write as _;
use std::io;
use std::sync::atomic::{AtomicU8, Ordering};

use serde_json::json;
use sha2::{Digest, Sha256};

use super::auth::Out;
use super::router::{AppRoute, Call};
use crate::server::{ClientHelloFacts, Conn, Next, Request, Stream};

/// Public synthetic cookie name used only by this fixture.
pub const CLEARANCE_COOKIE: &str = "teapot_clearance";
/// The deterministic clock when a request does not supply `X-Testbed-Now`.
pub const FIXED_NOW: u64 = 2_000_000_000;
/// Synthetic clearances live for five test-clock minutes.
pub const CLEARANCE_TTL: u64 = 300;

const MAX_HOST: usize = 253;
const MAX_USER_AGENT: usize = 512;
const MAX_COOKIE: usize = 96;
const MAX_TEST_TIME: u64 = 4_102_444_800; // 2100-01-01, a parse bound only.
const FIXTURE_KEY: &[u8] = b"teapot-testbed-public-fixture-key-v1";

const CLEARANCE_BIT: u8 = 1;
const FINGERPRINT_BIT: u8 = 2;
const RECHALLENGE_BIT: u8 = 4;
const ALL_BITS: u8 = CLEARANCE_BIT | FINGERPRINT_BIT | RECHALLENGE_BIT;
static SWITCHES: AtomicU8 = AtomicU8::new(ALL_BITS);

/// One behavior fixture; unlike the M5 catalogue, these are not findings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fixture {
    /// Stable fixture id.
    pub id: &'static str,
    /// Route path.
    pub path: &'static str,
    /// Vendor tag expected from the M4 classifier while challenged.
    pub vendor: &'static str,
}

/// One catalogue row per public challenge fixture.
pub const FIXTURES: &[Fixture] = &[
    Fixture {
        id: "clearance",
        path: "/app/challenge/clearance",
        vendor: "cloudflare",
    },
    Fixture {
        id: "fingerprint",
        path: "/app/challenge/fingerprint",
        vendor: "akamai",
    },
    Fixture {
        id: "rechallenge",
        path: "/app/challenge/rechallenge",
        vendor: "datadome",
    },
];

/// This group's routes, in the order documented above.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/challenge/clearance",
        "clearance",
        "synthetic JavaScript clearance bound to host, User-Agent and ClientHello",
    ),
    AppRoute::new(
        "GET",
        "/app/challenge/fingerprint",
        "fingerprint",
        "challenge a non-browser ClientHello shape",
    ),
    AppRoute::new(
        "GET",
        "/app/challenge/rechallenge",
        "rechallenge",
        "challenge again after one clearance retry",
    ),
    AppRoute::new(
        "GET",
        "/app/_protection",
        "switches",
        "show the local challenge fixture switches",
    ),
    AppRoute::new(
        "POST",
        "/app/_protection",
        "switch",
        "turn one local challenge fixture on or off",
    ),
];

fn enabled(bit: u8) -> bool {
    SWITCHES.load(Ordering::Relaxed) & bit != 0
}

fn switch_state() -> Out {
    let bits = SWITCHES.load(Ordering::Relaxed);
    Out::json(
        200,
        &json!({
            "clearance": bits & CLEARANCE_BIT != 0,
            "fingerprint": bits & FINGERPRINT_BIT != 0,
            "rechallenge": bits & RECHALLENGE_BIT != 0,
        }),
    )
}

fn set_switch(req: &Request) -> Out {
    let bit = match req.param("fixture") {
        Some("clearance") => CLEARANCE_BIT,
        Some("fingerprint") => FINGERPRINT_BIT,
        Some("rechallenge") => RECHALLENGE_BIT,
        Some("all") => ALL_BITS,
        _ => {
            return Out::json(
                400,
                &json!({ "error": "fixture must be clearance, fingerprint, rechallenge or all" }),
            );
        }
    };
    let on = match req.param("on") {
        Some("1") => true,
        Some("0") => false,
        _ => return Out::json(400, &json!({ "error": "on must be 0 or 1" })),
    };
    if on {
        SWITCHES.fetch_or(bit, Ordering::Relaxed);
    } else {
        SWITCHES.fetch_and(!bit, Ordering::Relaxed);
    }
    switch_state()
}

fn bounded_header(req: &Request, name: &str, max: usize) -> Option<String> {
    let raw = req.header(name)?;
    if raw.is_empty() || raw.len() > max {
        return None;
    }
    let value = std::str::from_utf8(raw).ok()?.trim();
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    Some(value.to_owned())
}

fn canonical_host(req: &Request) -> Option<String> {
    let raw = bounded_header(req, "host", MAX_HOST + 8)?;
    let host = if let Some(rest) = raw.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        if !after.is_empty()
            && !after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        inside
    } else if let Some((name, port)) = raw.rsplit_once(':') {
        if !name.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            name
        } else {
            raw.as_str()
        }
    } else {
        raw.as_str()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.len() > MAX_HOST
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }
    Some(host)
}

fn user_agent(req: &Request) -> Option<String> {
    bounded_header(req, "user-agent", MAX_USER_AGENT)
}

fn now(req: &Request) -> u64 {
    req.header("x-testbed-now")
        .filter(|v| v.len() <= 10)
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v <= MAX_TEST_TIME)
        .unwrap_or(FIXED_NOW)
}

fn client_fingerprint(facts: Option<&ClientHelloFacts>) -> Option<[u8; 32]> {
    let facts = facts?;
    let (extensions, alpn) = (facts.extensions()?, facts.alpn()?);
    let mut hash = Sha256::new();
    hash.update(b"teapot-testbed-client-hello-v1");
    let mut normalized_extensions = Vec::with_capacity(extensions.len());
    for extension in extensions {
        // Chromium intentionally permutes extensions and rotates GREASE
        // code points between otherwise identical handshakes. The fixture
        // binds the offered extension set, not those anti-fingerprinting
        // randomizations.
        let normalized = if crate::server::is_grease(*extension) {
            0x0a0a
        } else {
            *extension
        };
        normalized_extensions.push(normalized);
    }
    normalized_extensions.sort_unstable();
    hash.update(
        u16::try_from(normalized_extensions.len())
            .ok()?
            .to_be_bytes(),
    );
    for extension in normalized_extensions {
        hash.update(extension.to_be_bytes());
    }
    hash.update(u8::try_from(alpn.len()).ok()?.to_be_bytes());
    for protocol in alpn {
        hash.update(u8::try_from(protocol.len()).ok()?.to_be_bytes());
        hash.update(protocol);
    }
    Some(hash.finalize().into())
}

fn digest(host: &str, user_agent: &str, expires: u64, fingerprint: &[u8; 32]) -> String {
    let mut hash = Sha256::new();
    hash.update(FIXTURE_KEY);
    hash.update(u64::try_from(host.len()).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(host.as_bytes());
    hash.update(
        u64::try_from(user_agent.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hash.update(user_agent.as_bytes());
    hash.update(expires.to_be_bytes());
    hash.update(fingerprint);
    let mut out = String::with_capacity(64);
    for byte in hash.finalize() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn issue(
    host: &str,
    user_agent: &str,
    now: u64,
    facts: Option<&ClientHelloFacts>,
) -> Option<String> {
    let fingerprint = client_fingerprint(facts)?;
    let expires = now.saturating_add(CLEARANCE_TTL).min(MAX_TEST_TIME);
    Some(format!(
        "v2.{expires}.{}",
        digest(host, user_agent, expires, &fingerprint)
    ))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b)
        .fold(0u8, |different, (a, b)| different | (a ^ b))
        == 0
}

fn valid_cookie(
    cookie: Option<&str>,
    host: &str,
    user_agent: &str,
    now: u64,
    facts: Option<&ClientHelloFacts>,
) -> bool {
    let Some(fingerprint) = client_fingerprint(facts) else {
        return false;
    };
    let Some(cookie) = cookie.filter(|v| v.len() <= MAX_COOKIE) else {
        return false;
    };
    let mut parts = cookie.split('.');
    let (Some("v2"), Some(expires), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some(expires) = expires
        .parse::<u64>()
        .ok()
        .filter(|expires| *expires <= MAX_TEST_TIME && now < *expires)
    else {
        return false;
    };
    mac.len() == 64
        && mac.bytes().all(|b| b.is_ascii_hexdigit())
        && constant_time_eq(
            mac.as_bytes(),
            digest(host, user_agent, expires, &fingerprint).as_bytes(),
        )
}

fn clearance_ok<S: Stream>(conn: &Conn<S>, req: &Request, call: &Call) -> bool {
    let Some(host) = canonical_host(req) else {
        return false;
    };
    let Some(user_agent) = user_agent(req) else {
        return false;
    };
    valid_cookie(
        call.cookies.get(CLEARANCE_COOKIE),
        &host,
        &user_agent,
        now(req),
        conn.client_hello(),
    )
}

fn clearance_challenge<S: Stream>(conn: &Conn<S>, req: &Request) -> Out {
    let Some(host) = canonical_host(req) else {
        return cloudflare("A bounded Host header is required.", None);
    };
    let Some(user_agent) = user_agent(req) else {
        return cloudflare("A bounded User-Agent header is required.", None);
    };
    if req.param("hold") == Some("1") {
        return cloudflare("Waiting for the test operator to stop this solve.", None);
    }
    let Some(token) = issue(&host, &user_agent, now(req), conn.client_hello()) else {
        return cloudflare("A bounded TLS ClientHello fingerprint is required.", None);
    };
    cloudflare("Checking your browser before continuing.", Some(&token))
}

fn cloudflare(message: &str, cookie: Option<&str>) -> Out {
    let script = cookie.map_or_else(String::new, |token| {
        format!(
            "<script>document.cookie='{CLEARANCE_COOKIE}={token}; Path=/; SameSite=Lax'; location.reload();</script>"
        )
    });
    Out::html(
        403,
        &format!(
            "<!doctype html><html><head><title>Just a moment...</title></head><body><p>{message}</p>{script}<script>window._cf_chl_opt={{cType:'managed'}};</script></body></html>\n"
        ),
    )
    .with_header("cf-mitigated", "challenge".to_owned())
}

fn akamai() -> Out {
    Out::html(
        403,
        "<!doctype html><title>Access Denied</title><p>Access Denied</p><p>Reference #18.abc123.2000000000.def456</p>\n",
    )
}

fn datadome() -> Out {
    Out::html(
        403,
        concat!(
            "<!doctype html><title>Verification required</title><script>var dd=",
            "{",
            "fixture:true",
            "}",
            ";</script><p>Fixture challenge after retry.</p>\n",
        ),
    )
}

fn passed(which: &str) -> Out {
    Out::json(200, &json!({ "fixture": which, "passed": true }))
}

/// The fingerprint fixture's one admitted extension list.
///
/// Exactly these extensions, in this order, nothing more and nothing missing
/// (GREASE values aside, which the parser drops): SNI, groups, session
/// ticket, signature algorithms, ALPN, point formats, status request,
/// supported versions, PSK modes, key share, extended master secret. It is
/// what the testbed's own seeded rustls client sends (`tests/challenge.rs`,
/// `SeedRandom`).
pub const BROWSER_SHAPE: [u16; 11] = [0, 10, 35, 13, 16, 11, 5, 43, 45, 51, 23];

/// The fingerprint fixture's verdict: true lets the hello through.
///
/// True only for a hello that offers exactly `h2` then `http/1.1` and whose
/// extension list is exactly [`BROWSER_SHAPE`]. A synthetic fixture shape,
/// deliberately not a claim that these facts identify a real browser.
///
/// The verdict on a client never depends on chance (bn-2jf84). Chrome
/// shuffles its extensions on each hello, and so does the impersonate
/// backend's Chrome profile; a shuffle changes their order, not which ones a
/// profile's configuration sends. Every browser profile sends some that are
/// not in this list (renegotiation info, 65281, in all of them; captured in
/// `teapot-impersonate/tests/loopback_tls.rs`,
/// `every_browser_profile_is_challenged_by_the_testbed_fingerprint_fixture`),
/// so no hello of theirs is admitted, in any order. The older checks looked
/// only at the relative order of some extensions, and let a shuffled Chrome
/// hello through once in 24 (four of them) or once in 11! (eleven).
#[must_use]
pub fn fingerprint_admits(facts: Option<&ClientHelloFacts>) -> bool {
    let Some(facts) = facts else {
        return false;
    };
    let (Some(extensions), Some(alpn)) = (facts.extensions(), facts.alpn()) else {
        return false;
    };
    matches!(alpn, [h2, http1] if h2 == b"h2" && http1 == b"http/1.1")
        && extensions == BROWSER_SHAPE
}

fn out_for<S: Stream>(conn: &Conn<S>, req: &Request, call: &Call) -> Out {
    match call.id {
        "clearance" if !enabled(CLEARANCE_BIT) => passed("clearance-bypassed"),
        "clearance" if clearance_ok(conn, req, call) => passed("clearance"),
        "fingerprint" if !enabled(FINGERPRINT_BIT) => passed("fingerprint-bypassed"),
        "fingerprint" if fingerprint_admits(conn.client_hello()) => passed("fingerprint"),
        "fingerprint" => akamai(),
        "rechallenge" if !enabled(RECHALLENGE_BIT) => passed("rechallenge-bypassed"),
        "rechallenge" if clearance_ok(conn, req, call) => datadome(),
        "clearance" | "rechallenge" => clearance_challenge(conn, req),
        "switches" => switch_state(),
        "switch" => set_switch(req),
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// Serve one matched challenge route.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let out = out_for(conn, req, call);
    let headers: Vec<(&str, &str)> = out
        .headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use teapot_core::challenge::classify;
    use teapot_core::flow::Headers;

    use super::super::router::{documented_rows, groups, match_pattern};
    use super::*;

    fn request(extra: &str) -> Request {
        let raw = format!(
            "GET /app/challenge/clearance HTTP/1.1\r\nHost: testbed\r\nUser-Agent: Fixture Browser/1\r\n{extra}\r\n"
        );
        Request::parse(raw.as_bytes())
            .expect("parse")
            .expect("whole")
            .0
    }

    fn client_hello() -> ClientHelloFacts {
        ClientHelloFacts::Parsed {
            extensions: vec![0, 5, 10, 13, 16, 43, 51],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    }

    #[test]
    fn docs_catalogue_and_routes_are_one_table() {
        let documented = documented_rows(include_str!("challenge.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|route| format!("{} {}", route.method, route.pattern))
            .collect();
        assert_eq!(documented, actual);
        let all: Vec<_> = groups().into_iter().flatten().collect();
        for fixture in FIXTURES {
            assert!(all.iter().any(|route| {
                route.method == "GET" && match_pattern(route.pattern, fixture.path).is_some()
            }));
        }
        assert_eq!(FIXTURES.len(), 3);
    }

    #[test]
    fn cookie_is_bound_to_host_user_agent_expiry_and_client_hello() {
        let facts = client_hello();
        let token =
            issue("testbed", "Fixture Browser/1", FIXED_NOW, Some(&facts)).expect("parsed hello");
        assert!(valid_cookie(
            Some(&token),
            "testbed",
            "Fixture Browser/1",
            FIXED_NOW,
            Some(&facts),
        ));
        assert!(!valid_cookie(
            Some(&token),
            "other.testbed.test",
            "Fixture Browser/1",
            FIXED_NOW,
            Some(&facts),
        ));
        assert!(!valid_cookie(
            Some(&token),
            "testbed",
            "Other Browser/1",
            FIXED_NOW,
            Some(&facts),
        ));
        assert!(!valid_cookie(
            Some(&token),
            "testbed",
            "Fixture Browser/1",
            FIXED_NOW + CLEARANCE_TTL,
            Some(&facts),
        ));
        let changed = ClientHelloFacts::Parsed {
            extensions: vec![0, 10, 13, 16, 43, 51],
            alpn: vec![b"http/1.1".to_vec()],
        };
        assert!(!valid_cookie(
            Some(&token),
            "testbed",
            "Fixture Browser/1",
            FIXED_NOW,
            Some(&changed),
        ));
        assert!(!valid_cookie(
            Some(&token),
            "testbed",
            "Fixture Browser/1",
            FIXED_NOW,
            None,
        ));
        assert!(!valid_cookie(
            Some(&token),
            "testbed",
            "Fixture Browser/1",
            FIXED_NOW,
            Some(&ClientHelloFacts::Malformed),
        ));
        assert!(!valid_cookie(
            Some("v2.2000000300.wrong"),
            "testbed",
            "Fixture Browser/1",
            FIXED_NOW,
            Some(&facts),
        ));
        assert!(issue("testbed", "Fixture Browser/1", FIXED_NOW, None).is_none());
    }

    #[test]
    fn clearance_fingerprint_normalizes_grease_code_points_only() {
        let a = ClientHelloFacts::Parsed {
            extensions: vec![0x0a0a, 0, 16, 43, 51],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        let b = ClientHelloFacts::Parsed {
            extensions: vec![51, 0xfafa, 43, 0, 16],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        let changed = ClientHelloFacts::Parsed {
            extensions: vec![0xfafa, 0, 13, 16, 43, 51],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        let grease_lookalike = ClientHelloFacts::Parsed {
            extensions: vec![0x1a2a, 0, 16, 43, 51],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        assert_eq!(client_fingerprint(Some(&a)), client_fingerprint(Some(&b)));
        assert_ne!(
            client_fingerprint(Some(&a)),
            client_fingerprint(Some(&changed))
        );
        assert_ne!(
            client_fingerprint(Some(&a)),
            client_fingerprint(Some(&grease_lookalike)),
            "a non-GREASE extension whose nibbles merely resemble GREASE is preserved"
        );
    }

    #[test]
    fn all_challenge_shapes_have_the_catalogued_m4_vendor() {
        let req = request("");
        let challenges = [cloudflare("test", None), akamai(), datadome()];
        for (fixture, out) in FIXTURES.iter().zip(challenges) {
            let body = String::from_utf8_lossy(&out.body).to_ascii_lowercase();
            assert!(!body.contains("http://"), "{}", fixture.id);
            assert!(!body.contains("https://"), "{}", fixture.id);
            let mut headers = Headers::new();
            for (name, value) in &out.headers {
                headers.push(*name, value.as_str());
            }
            let challenge = classify(out.status, &headers, &out.body).expect(fixture.id);
            assert_eq!(challenge.vendor, fixture.vendor, "{}", fixture.id);
        }
        assert_eq!(canonical_host(&req).as_deref(), Some("testbed"));
    }

    const H2_H1: [&[u8]; 2] = [b"h2", b"http/1.1"];

    fn hello(extensions: &[u16], alpn: &[&[u8]]) -> ClientHelloFacts {
        ClientHelloFacts::Parsed {
            extensions: extensions.to_vec(),
            alpn: alpn.iter().map(|p| p.to_vec()).collect(),
        }
    }

    #[test]
    fn browser_shape_needs_the_exact_list_and_browser_alpn() {
        assert!(fingerprint_admits(Some(&hello(&BROWSER_SHAPE, &H2_H1))));
        // bn-2jf84: nothing extra, wherever it is.
        for at in 0..=BROWSER_SHAPE.len() {
            let mut extra = BROWSER_SHAPE.to_vec();
            extra.insert(at, 27);
            assert!(
                !fingerprint_admits(Some(&hello(&extra, &H2_H1))),
                "{extra:?}"
            );
        }
        // Nothing missing.
        for at in 0..BROWSER_SHAPE.len() {
            let mut missing = BROWSER_SHAPE.to_vec();
            missing.remove(at);
            assert!(
                !fingerprint_admits(Some(&hello(&missing, &H2_H1))),
                "{missing:?}"
            );
        }
        let mut repeated = BROWSER_SHAPE.to_vec();
        repeated.push(0);
        assert!(!fingerprint_admits(Some(&hello(&repeated, &H2_H1))));
        // The older check's own example: SNI < ALPN < versions < key share.
        let ascending = [0, 5, 10, 11, 13, 16, 23, 35, 43, 45, 51];
        assert!(!fingerprint_admits(Some(&hello(&ascending, &H2_H1))));
        assert!(!fingerprint_admits(Some(&hello(
            &BROWSER_SHAPE,
            &[b"http/1.1"]
        ))));
        assert!(!fingerprint_admits(Some(&hello(
            &BROWSER_SHAPE,
            &[b"h2", b"http/1.1", b"http/1.0"]
        ))));
        assert!(!fingerprint_admits(Some(&ClientHelloFacts::Malformed)));
        assert!(!fingerprint_admits(None));
    }

    /// bn-2jf84: whatever order a shuffling client draws, only the one list
    /// passes. Of every order of the first seven, one passes (the older
    /// checks passed 2520, then 1, of these 5040); with any extension of a
    /// browser's set added (certificate compression 27), none does.
    #[test]
    fn a_shuffled_hello_passes_only_as_the_one_exact_list() {
        fn orders(rest: &mut Vec<u16>, done: &mut Vec<u16>, out: &mut Vec<Vec<u16>>) {
            if rest.is_empty() {
                out.push(done.clone());
            }
            for i in 0..rest.len() {
                done.push(rest.remove(i));
                orders(rest, done, out);
                rest.insert(i, done.pop().expect("pushed"));
            }
        }
        let (first, last) = BROWSER_SHAPE.split_at(7);
        let mut all = Vec::new();
        orders(&mut first.to_vec(), &mut Vec::new(), &mut all);
        assert_eq!(all.len(), 5040);
        let full = |mut extensions: Vec<u16>| {
            extensions.extend_from_slice(last);
            extensions
        };
        let passing: Vec<_> = all
            .iter()
            .cloned()
            .map(full)
            .filter(|extensions| fingerprint_admits(Some(&hello(extensions, &H2_H1))))
            .collect();
        assert_eq!(passing, vec![BROWSER_SHAPE.to_vec()]);
        let with_27 = all
            .into_iter()
            .map(full)
            .map(|mut extensions| {
                extensions.push(27);
                extensions
            })
            .filter(|extensions| fingerprint_admits(Some(&hello(extensions, &H2_H1))))
            .count();
        assert_eq!(with_27, 0);
    }

    #[test]
    fn request_inputs_are_bounded() {
        let raw = format!(
            "GET /app/challenge/clearance HTTP/1.1\r\nHost: testbed\r\nUser-Agent: {}\r\n\r\n",
            "x".repeat(600),
        );
        let oversized = Request::parse(raw.as_bytes())
            .expect("parse")
            .expect("whole")
            .0;
        assert!(user_agent(&oversized).is_none());
        assert!(!valid_cookie(
            Some(&"x".repeat(MAX_COOKIE + 1)),
            "testbed",
            "Fixture Browser/1",
            FIXED_NOW,
            Some(&client_hello()),
        ));
    }
}
