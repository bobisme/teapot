//! Planted passive issues (plan 12, M5).
//!
//! One planted instance per passive
//! check (missing and weak security headers, cookie flags, a permissive
//! CORS policy, a version banner, a stack trace, an internal IP, a source
//! map, a directory listing, a fake-format secret, mixed content, a form
//! over HTTP, a cacheable authenticated page, JWT issues, a POST form with
//! no CSRF token) and clean control pages that do everything right.
//! `ROUTES` and `serve` as every group; its catalogue rows are `EXPECTED`
//! and `CLEAN` here, chained by `crate::catalogue`.
//!
//! Owner: bn-1pxa (M5, notes/m5-layout.md).
//!
//! # How a crawl or a test reaches it
//!
//! Nothing outside this section links here, so the M4 crawl tests keep
//! their page counts. The section's own entry is `GET /app/passive/`, which
//! links every page below (a seed: `crawl start http://127.0.0.1:PORT/app/passive/`).
//! A request to any page needs no login and changes no state: there are no
//! counters here, so the section is correct under threads and under one
//! process per test.
//!
//! # Every page but the two header pages sends the good header set
//!
//! `Content-Security-Policy` (with `frame-ancestors 'none'`),
//! `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`,
//! `Strict-Transport-Security` and `Cache-Control: no-store`; no `Server`
//! header. So a page reports only the issue it plants, and the
//! host-wide header findings come only from `/app/passive/headers/*`.
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/passive/` | The section's index: links every page (the crawl seed) |
//! | `GET /app/passive/headers/bare` | PLANTED: no security header at all |
//! | `GET /app/passive/headers/weak` | PLANTED: a weak CSP, a wrong `nosniff`, `unsafe-url`, a short HSTS |
//! | `GET /app/passive/clean/headers` | Control: the good set, framing by CSP `frame-ancestors` only |
//! | `GET /app/passive/clean/framing-xfo` | Control: framing by `X-Frame-Options` only |
//! | `GET /app/passive/cookies/insecure` | PLANTED: a session cookie with no flag |
//! | `GET /app/passive/cookies/prefix` | PLANTED: `__Host-` and `__Secure-` cookies that break their rules |
//! | `GET /app/passive/cookies/url-token` | PLANTED: a session token in the URL (`?sessionid=`) |
//! | `GET /app/passive/clean/cookies` | Control: correctly flagged cookies, right prefix use |
//! | `GET /app/passive/cors/wildcard-credentials` | PLANTED: `*` with credentials |
//! | `GET /app/passive/cors/null-origin` | PLANTED: `null` origin allowed with credentials |
//! | `GET /app/passive/cors/reflect` | PLANTED: echoes any `Origin` with credentials (the check needs two different origins) |
//! | `GET /app/passive/cors/broad` | PLANTED: `*` origin with `PUT, DELETE, PATCH` allowed |
//! | `GET /app/passive/clean/cors-allowlist` | Control: echoes only an allowed origin |
//! | `GET /app/passive/clean/cors-public` | Control: `*` on public data, no credentials |
//! | `GET /app/passive/clean/cors-narrow` | Control: `*` on public data, `GET, POST` and `content-type` only |
//! | `GET /app/passive/disclosure/banner` | PLANTED: `Server`, `X-Powered-By` and `X-AspNet-Version` with versions |
//! | `GET /app/passive/clean/banner` | Control: `Server: nginx`, no version |
//! | `GET /app/passive/disclosure/stack-trace` | PLANTED: a `500` with a Java and a Python stack trace |
//! | `GET /app/passive/clean/error-page` | Control: a `500` with a generic message |
//! | `GET /app/passive/clean/docs-exception` | Control: prose about exceptions, no frames |
//! | `GET /app/passive/disclosure/internal-ip` | PLANTED: private and loopback addresses in the body |
//! | `GET /app/passive/clean/versions` | Control: a changelog of four-part versions and non-private addresses |
//! | `GET /app/passive/assets/app.js` | PLANTED: a script that names its source map |
//! | `GET /app/passive/assets/app.js.map` | PLANTED: the source map itself |
//! | `GET /app/passive/assets/clean.js` | Control: a script with no source map |
//! | `GET /app/passive/files/` | PLANTED: an auto-generated directory listing |
//! | `GET /app/passive/clean/articles` | Control: an ordinary page titled "Index of articles" |
//! | `GET /app/passive/disclosure/secret` | PLANTED: fake-format AWS and GitHub keys in a body |
//! | `GET /app/passive/clean/not-secrets` | Control: strings that look like keys and are not |
//! | `GET /app/passive/transport/mixed-content` | PLANTED: scripts and images loaded over `http://` |
//! | `GET /app/passive/clean/https-links` | Control: `https` subresources, a plain `http` hyperlink |
//! | `GET /app/passive/transport/login-form` | PLANTED: a password form that posts to `http://` |
//! | `GET /app/passive/clean/form-search` | Control: a `GET` search form |
//! | `GET /app/passive/transport/account` | PLANTED: a personal page, `Cache-Control: public` |
//! | `GET /app/passive/clean/account` | Control: a personal page, `no-store, private` |
//! | `GET /app/passive/clean/cache-public` | Control: a public page, cacheable, no credentials |
//! | `GET /app/passive/jwt/alg-none` | PLANTED: a token with `alg: none` |
//! | `GET /app/passive/jwt/long-expiry` | PLANTED: a token that lives ten years |
//! | `GET /app/passive/jwt/no-expiry` | PLANTED: a token with no `exp` |
//! | `GET /app/passive/jwt/sensitive-claims` | PLANTED: a token whose claims hold a password and an ID number |
//! | `GET /app/passive/clean/jwt` | Control: `HS256`, 15 minutes, harmless claims |
//! | `GET /app/passive/clean/jwt-docs` | Control: prose that shows `"alg":"none"` as an example |
//! | `GET /app/passive/csrf/transfer` | PLANTED: a `POST` form with no token; sets a cookie with no `SameSite` |
//! | `POST /app/passive/csrf/transfer` | The form's target; answers `200` and does nothing |
//! | `GET /app/passive/clean/csrf-token` | Control: a `POST` form with a token |
//! | `GET /app/passive/clean/csrf-samesite` | Control: a form with no token, a `SameSite=Lax` cookie |
//! | `GET /app/passive/clean/session-lax` | Control (bn-nrr8): sets the session cookie `lax_session` with `SameSite=Lax`; no form |
//! | `GET /app/passive/clean/csrf-later` | Control (bn-nrr8): a form with no token, sets nothing; asked with the `lax_session` cookie set earlier |
//! | `GET /app/passive/csrf/session-bare` | PLANTED (bn-nrr8): sets the session cookie `bare_session` with no `SameSite`; no form |
//! | `GET /app/passive/csrf/later` | PLANTED (bn-nrr8): a form with no token, sets nothing; asked with the `bare_session` cookie set earlier |
//!
//! # Secrets and fixtures
//!
//! Every secret-looking value here is fake and says so: the AWS key is the
//! example key AWS publishes in its documentation (it ends in `EXAMPLE` and
//! was never issued), the GitHub-style token is `ghp_` and thirty `FAKE`
//! characters with a wrong CRC-32 checksum (GitHub's tokens end in a
//! base-62 CRC-32 of the first thirty characters; a test proves this one
//! does not match), and the JWT signing key is a public constant. The GitHub
//! token is built at run time so the source holds no complete token. Marker
//! values (`PASSIVE-MARKER-...`) are the values the leak tests search for.

use std::fmt::Write as _;
use std::io;

use serde_json::json;
use sha2::{Digest, Sha256};

use super::router::{AppRoute, Call};
use crate::catalogue::{Clean, Planted};
use crate::server::{Conn, Next, Request, Stream};

/// The section's routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new("GET", "/app/passive/", "index", "the section's index"),
    AppRoute::new(
        "GET",
        "/app/passive/headers/bare",
        "headers_bare",
        "no security header",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/headers/weak",
        "headers_weak",
        "weak security headers",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/headers",
        "clean_headers",
        "good headers",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/framing-xfo",
        "clean_framing_xfo",
        "framing by X-Frame-Options",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/cookies/insecure",
        "cookies_insecure",
        "a cookie with no flag",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/cookies/prefix",
        "cookies_prefix",
        "broken cookie prefixes",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/cookies/url-token",
        "cookies_url_token",
        "a session token in the URL",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/cookies",
        "clean_cookies",
        "correct cookies",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/cors/wildcard-credentials",
        "cors_wildcard",
        "* with credentials",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/cors/null-origin",
        "cors_null",
        "null origin allowed",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/cors/reflect",
        "cors_reflect",
        "any origin echoed",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/cors/broad",
        "cors_broad",
        "write methods allowed",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/cors-allowlist",
        "clean_cors_allowlist",
        "allowed origin only",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/cors-public",
        "clean_cors_public",
        "public wildcard",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/cors-narrow",
        "clean_cors_narrow",
        "a narrow public policy",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/disclosure/banner",
        "disclosure_banner",
        "version banners",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/banner",
        "clean_banner",
        "a banner with no version",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/disclosure/stack-trace",
        "disclosure_stack",
        "stack traces",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/error-page",
        "clean_error_page",
        "a generic error page",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/docs-exception",
        "clean_docs_exception",
        "prose about exceptions",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/disclosure/internal-ip",
        "disclosure_ip",
        "internal addresses",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/versions",
        "clean_versions",
        "version numbers",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/assets/app.js",
        "asset_app_js",
        "a script with a source map",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/assets/app.js.map",
        "asset_app_map",
        "the source map",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/assets/clean.js",
        "asset_clean_js",
        "a script without one",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/files/",
        "files_listing",
        "a directory listing",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/articles",
        "clean_articles",
        "an index of articles",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/disclosure/secret",
        "disclosure_secret",
        "fake keys",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/not-secrets",
        "clean_not_secrets",
        "look-alikes of keys",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/transport/mixed-content",
        "transport_mixed",
        "http subresources",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/https-links",
        "clean_https_links",
        "https subresources",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/transport/login-form",
        "transport_login",
        "a password form to http",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/form-search",
        "clean_form_search",
        "a search form",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/transport/account",
        "transport_account",
        "a cacheable personal page",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/account",
        "clean_account",
        "a private personal page",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/cache-public",
        "clean_cache_public",
        "a cacheable public page",
    ),
    AppRoute::new("GET", "/app/passive/jwt/alg-none", "jwt_none", "alg none"),
    AppRoute::new(
        "GET",
        "/app/passive/jwt/long-expiry",
        "jwt_long",
        "a ten-year token",
    ),
    AppRoute::new("GET", "/app/passive/jwt/no-expiry", "jwt_no_exp", "no exp"),
    AppRoute::new(
        "GET",
        "/app/passive/jwt/sensitive-claims",
        "jwt_claims",
        "sensitive claims",
    ),
    AppRoute::new("GET", "/app/passive/clean/jwt", "clean_jwt", "a good token"),
    AppRoute::new(
        "GET",
        "/app/passive/clean/jwt-docs",
        "clean_jwt_docs",
        "alg none in prose",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/csrf/transfer",
        "csrf_form",
        "a form with no token",
    ),
    AppRoute::new(
        "POST",
        "/app/passive/csrf/transfer",
        "csrf_post",
        "the form's target",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/csrf-token",
        "clean_csrf_token",
        "a form with a token",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/csrf-samesite",
        "clean_csrf_samesite",
        "a SameSite cookie",
    ),
    // bn-nrr8: the SameSite memory across pages (csrf.form-no-token keeps,
    // per host, which session cookies were set with SameSite).
    AppRoute::new(
        "GET",
        "/app/passive/clean/session-lax",
        "clean_session_lax",
        "sets a SameSite=Lax session cookie",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/clean/csrf-later",
        "clean_csrf_later",
        "a form after the Lax cookie",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/csrf/session-bare",
        "csrf_session_bare",
        "sets a session cookie with no SameSite",
    ),
    AppRoute::new(
        "GET",
        "/app/passive/csrf/later",
        "csrf_later",
        "a form after the bare cookie",
    ),
];

// ---------------------------------------------------------------------
// Fixture values.

/// The cookie value the cookie issues carry; no finding may hold it.
const SESSION_MARKER: &str = "PASSIVE-MARKER-SESSION-0001";
/// The session token in the URL of the URL-token page.
const URL_MARKER: &str = "PASSIVE-MARKER-URL-0001";
/// bn-nrr8: the session cookie set with `SameSite=Lax`, and what the later
/// form page's request sends.
const LAX_MARKER: &str = "PASSIVE-MARKER-LAX-0001";
const LAX_COOKIE: &str = "lax_session=PASSIVE-MARKER-LAX-0001";
/// bn-nrr8: the session cookie set with no `SameSite`, and what the later
/// form page's request sends.
const BARE_MARKER: &str = "PASSIVE-MARKER-BARE-0001";
const BARE_COOKIE: &str = "bare_session=PASSIVE-MARKER-BARE-0001";
/// The cookie a caller sends to the account pages.
const ACCOUNT_COOKIE: &str = "sid=PASSIVE-MARKER-ACCOUNT-0001";
/// A password inside the sensitive-claims token (fake).
const PASSWORD_MARKER: &str = "PASSIVE-MARKER-PASSWORD-0001";
/// AWS's documented example access key id: never issued, ends in `EXAMPLE`.
pub const FAKE_AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
/// The thirty characters of the fake GitHub-style token.
const FAKE_GITHUB_BODY: &str = "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFA";
/// The checksum field of the fake token: not the CRC-32 of its body.
const FAKE_GITHUB_CHECKSUM: &str = "000000";
/// The allowed origin of the allowlist control.
const ALLOWED_ORIGIN: &str = "http://app.teapot.test";
/// The public signing key of the testbed's tokens. Not a secret.
const JWT_KEY: &[u8] = b"testbed-public-fake-signing-key";
/// The fixed issue time of every token (no clock).
const JWT_IAT: u64 = 1_700_000_000;

/// The GitHub-style fake token, `ghp_` + body + a wrong checksum.
#[must_use]
pub fn fake_github_token() -> String {
    format!("{}_{FAKE_GITHUB_BODY}{FAKE_GITHUB_CHECKSUM}", "ghp")
}

// ---------------------------------------------------------------------
// The catalogue rows.

/// The CSP, framing, and other good headers every page but a header page sends.
const GOOD_CSP: &str =
    "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'";

/// Every planted passive issue.
///
/// Check ids are suggestions in the form `<family>.<name>`; the bundled
/// check bones map their own ids to the `key` (see the module's catalogue
/// docs in `crate::catalogue`).
pub const EXPECTED: &[Planted] = &[
    // --- headers (bn-3j26): bare page, judged once per host.
    Planted::new(
        "csp-missing",
        "headers.csp-missing",
        "/app/passive/headers/bare",
        "response-header:content-security-policy",
        "no Content-Security-Policy",
    )
    .absent("Content-Security-Policy")
    .host_wide(),
    Planted::new(
        "hsts-missing",
        "headers.hsts-missing",
        "/app/passive/headers/bare",
        "response-header:strict-transport-security",
        "no Strict-Transport-Security on an https response",
    )
    .absent("Strict-Transport-Security")
    .https_only()
    .host_wide(),
    Planted::new(
        "nosniff-missing",
        "headers.content-type-options-missing",
        "/app/passive/headers/bare",
        "response-header:x-content-type-options",
        "no X-Content-Type-Options",
    )
    .absent("X-Content-Type-Options")
    .host_wide(),
    Planted::new(
        "framing-missing",
        "headers.framing-missing",
        "/app/passive/headers/bare",
        "response-header:x-frame-options",
        "neither X-Frame-Options nor CSP frame-ancestors",
    )
    .absent("X-Frame-Options")
    .host_wide(),
    Planted::new(
        "referrer-policy-missing",
        "headers.referrer-policy-missing",
        "/app/passive/headers/bare",
        "response-header:referrer-policy",
        "no Referrer-Policy",
    )
    .absent("Referrer-Policy")
    .host_wide(),
    Planted::new(
        "permissions-policy-missing",
        "headers.permissions-policy-missing",
        "/app/passive/headers/bare",
        "response-header:permissions-policy",
        "no Permissions-Policy",
    )
    .absent("Permissions-Policy")
    .host_wide(),
    // --- headers: weak page.
    Planted::new(
        "csp-weak",
        "headers.csp-weak",
        "/app/passive/headers/weak",
        "response-header:content-security-policy",
        "a CSP that allows any source, inline script and eval",
    )
    .present("default-src * 'unsafe-inline' 'unsafe-eval'")
    .host_wide(),
    Planted::new(
        "hsts-weak",
        "headers.hsts-weak",
        "/app/passive/headers/weak",
        "response-header:strict-transport-security",
        "HSTS max-age of 300 seconds, no includeSubDomains",
    )
    .present("Strict-Transport-Security: max-age=300")
    .https_only()
    .host_wide(),
    Planted::new(
        "nosniff-invalid",
        "headers.content-type-options-invalid",
        "/app/passive/headers/weak",
        "response-header:x-content-type-options",
        "X-Content-Type-Options has a value other than nosniff",
    )
    .present("X-Content-Type-Options: sniff")
    .host_wide(),
    Planted::new(
        "referrer-policy-weak",
        "headers.referrer-policy-weak",
        "/app/passive/headers/weak",
        "response-header:referrer-policy",
        "Referrer-Policy unsafe-url sends the full URL cross-origin",
    )
    .present("Referrer-Policy: unsafe-url")
    .host_wide(),
    // --- cookies (bn-3j26).
    Planted::new(
        "cookie-no-secure",
        "cookies.no-secure",
        "/app/passive/cookies/insecure",
        "response-cookie:session",
        "session cookie without Secure",
    )
    .present("Set-Cookie: session=")
    .marker(SESSION_MARKER)
    .host_wide(),
    Planted::new(
        "cookie-no-httponly",
        "cookies.no-httponly",
        "/app/passive/cookies/insecure",
        "response-cookie:session",
        "session cookie without HttpOnly",
    )
    .present("Set-Cookie: session=")
    .marker(SESSION_MARKER)
    .host_wide(),
    Planted::new(
        "cookie-no-samesite",
        "cookies.no-samesite",
        "/app/passive/cookies/insecure",
        "response-cookie:session",
        "session cookie without SameSite",
    )
    .present("Set-Cookie: session=")
    .marker(SESSION_MARKER)
    .host_wide(),
    Planted::new(
        "cookie-host-prefix",
        "cookies.host-prefix",
        "/app/passive/cookies/prefix",
        "response-cookie:__host-sid",
        "a __Host- cookie with Path=/app/passive instead of Path=/",
    )
    .present("Set-Cookie: __Host-sid=")
    .marker(SESSION_MARKER)
    .host_wide(),
    Planted::new(
        "cookie-secure-prefix",
        "cookies.secure-prefix",
        "/app/passive/cookies/prefix",
        "response-cookie:__secure-tok",
        "a __Secure- cookie without Secure",
    )
    .present("Set-Cookie: __Secure-tok=")
    .marker(SESSION_MARKER)
    .host_wide(),
    Planted::new(
        "cookie-prefix-no-secure",
        "cookies.no-secure",
        "/app/passive/cookies/prefix",
        "response-cookie:__secure-tok",
        "the same cookie also lacks Secure (a plain no-secure finding)",
    )
    .present("Set-Cookie: __Secure-tok=")
    .marker(SESSION_MARKER)
    .host_wide(),
    // bn-g3fx: the SameSite controls set their session cookie without Secure
    // (a Secure cookie that arrives over plain http is ignored, so it could
    // not cover the form); over http that is a true cookies.no-secure.
    Planted::new(
        "cookie-samesite-control-no-secure",
        "cookies.no-secure",
        "/app/passive/clean/csrf-samesite",
        "response-cookie:sid",
        "the SameSite control's session cookie, sent over http without Secure",
    )
    .present("Set-Cookie: sid=")
    .marker(SESSION_MARKER)
    .host_wide(),
    Planted::new(
        "cookie-lax-session-no-secure",
        "cookies.no-secure",
        "/app/passive/clean/session-lax",
        "response-cookie:lax_session",
        "the later-form control's session cookie, sent over http without Secure",
    )
    .present("Set-Cookie: lax_session=")
    .marker(LAX_MARKER)
    .host_wide(),
    // The planted later-form's cookie is not Secure either, so that it reaches
    // the jar over http and rides the forged request.
    Planted::new(
        "cookie-bare-session-no-secure",
        "cookies.no-secure",
        "/app/passive/csrf/session-bare",
        "response-cookie:bare_session",
        "the planted later-form's session cookie, sent over http without Secure",
    )
    .present("Set-Cookie: bare_session=")
    .marker(BARE_MARKER)
    .host_wide(),
    Planted::new(
        "cookie-session-in-url",
        "cookies.session-in-url",
        "/app/passive/cookies/url-token?sessionid=PASSIVE-MARKER-URL-0001",
        "request-query:sessionid",
        "a session token in the query string of the URL",
    )
    .present("sessionid=")
    .marker(URL_MARKER),
    // --- CORS (bn-3j26).
    Planted::new(
        "cors-wildcard-credentials",
        "cors.wildcard-credentials",
        "/app/passive/cors/wildcard-credentials",
        "response-header:access-control-allow-origin",
        "Access-Control-Allow-Origin * with Allow-Credentials true",
    )
    .present("Access-Control-Allow-Origin: *"),
    Planted::new(
        "cors-null-origin",
        "cors.null-origin",
        "/app/passive/cors/null-origin",
        "response-header:access-control-allow-origin",
        "the null origin is allowed, with credentials",
    )
    .present("Access-Control-Allow-Origin: null"),
    // Reflection is judged only after two different origins were echoed by
    // one endpoint (one echo looks like an allowlist): a test sends this
    // row's origin and a second one.
    Planted::new(
        "cors-origin-reflection",
        "cors.origin-reflection",
        "/app/passive/cors/reflect",
        "response-header:access-control-allow-origin",
        "any Origin is echoed with Allow-Credentials true",
    )
    .present("Access-Control-Allow-Origin: https://evil-one.teapot.test")
    .request(&[("Origin", "https://evil-one.teapot.test")]),
    // The same page as the ACTIVE check `cors.reflect` sees it: the scan
    // sends its own Origin and the page echoes it with credentials. The
    // active check confirming the passive one is the product working
    // (bn-ldf6); the active section's table is tied to its fix switches, so
    // the row is here, beside the page.
    Planted::new(
        "cors-reflect-passive-page",
        super::active::check::CORS,
        "/app/passive/cors/reflect",
        "request-header:origin",
        "any Origin is echoed with Allow-Credentials true (the active check sends its own)",
    )
    .present("Access-Control-Allow-Origin: https://evil-one.teapot.test")
    .request(&[("Origin", "https://evil-one.teapot.test")]),
    Planted::new(
        "cors-broad-policy",
        "cors.broad-policy",
        "/app/passive/cors/broad",
        "response-header:access-control-allow-origin",
        "PUT, DELETE and PATCH allowed to any origin",
    )
    .present("Access-Control-Allow-Methods: GET, PUT, DELETE, PATCH"),
    // --- disclosure (bn-3cr6). A version banner is a property of the
    // host: judged once per host, reported at `/` (bn-1w1t).
    Planted::new(
        "banner-server",
        "disclosure.server-banner",
        "/app/passive/disclosure/banner",
        "response-header:server",
        "Server names a product and its version",
    )
    .present("Server: Apache/2.4.29 (Ubuntu)")
    .host_wide(),
    Planted::new(
        "banner-x-powered-by",
        "disclosure.x-powered-by",
        "/app/passive/disclosure/banner",
        "response-header:x-powered-by",
        "X-Powered-By names the language and its version",
    )
    .present("X-Powered-By: PHP/5.6.40")
    .host_wide(),
    Planted::new(
        "banner-aspnet",
        "disclosure.aspnet-version",
        "/app/passive/disclosure/banner",
        "response-header:x-aspnet-version",
        "X-AspNet-Version names the framework version",
    )
    .present("X-AspNet-Version: 4.0.30319")
    .host_wide(),
    Planted::new(
        "stack-trace-java",
        "disclosure.stack-trace",
        "/app/passive/disclosure/stack-trace",
        "response-body:",
        "a Java stack trace with class, file and line",
    )
    .present("at com.example.shop.OrderService.total(OrderService.java:88)")
    .status(500),
    Planted::new(
        "stack-trace-python",
        "disclosure.stack-trace",
        "/app/passive/disclosure/stack-trace",
        "response-body:",
        "a Python traceback with file paths and lines",
    )
    .present("File \"/srv/shop/views.py\", line 42, in order_total")
    .status(500),
    Planted::new(
        "internal-ip",
        "disclosure.internal-ip",
        "/app/passive/disclosure/internal-ip",
        "response-body:",
        "RFC 1918 and loopback addresses in the body",
    )
    .present("10.12.0.7")
    .status(502),
    Planted::new(
        "source-map-reference",
        "disclosure.source-map",
        "/app/passive/assets/app.js",
        "response-body:",
        "the script ends with a sourceMappingURL comment",
    )
    .present("//# sourceMappingURL=app.js.map"),
    Planted::new(
        "source-map-file",
        "disclosure.source-map",
        "/app/passive/assets/app.js.map",
        "response-body:",
        "a source map (version 3, with sources and sourcesContent) is served",
    )
    .present("\"sourcesContent\""),
    Planted::new(
        "directory-listing",
        "disclosure.directory-listing",
        "/app/passive/files/",
        "response-body:",
        "an auto-generated Index of listing with a Parent Directory link",
    )
    .present("<title>Index of /app/passive/files</title>"),
    Planted::new(
        "secret-aws",
        "disclosure.secret-aws-access-key",
        "/app/passive/disclosure/secret",
        "response-body:",
        "an AWS access key id in a response (the documented example key)",
    )
    .present("aws_access_key_id")
    .marker(FAKE_AWS_KEY),
    Planted::new(
        "secret-github",
        "disclosure.secret-github-token",
        "/app/passive/disclosure/secret",
        "response-body:",
        "a GitHub-style personal access token (wrong checksum, fake body)",
    )
    .present("github_token")
    .marker("ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFA"),
    // --- transport (bn-3cr6).
    Planted::new(
        "mixed-content",
        "transport.mixed-content",
        "/app/passive/transport/mixed-content",
        "response-body:",
        "an https page loads a script and an image over http",
    )
    .present("src=\"http://cdn.teapot-testbed.invalid/lib.js\"")
    .https_only(),
    Planted::new(
        "form-over-http",
        "transport.form-http",
        "/app/passive/transport/login-form",
        "response-body:",
        "a password form whose action is an http URL",
    )
    .present("action=\"http://login.teapot-testbed.invalid/signin\""),
    Planted::new(
        "cacheable-authenticated",
        "transport.cacheable-auth",
        "/app/passive/transport/account",
        "response-header:cache-control",
        "a response to a request with a session cookie that any cache may store",
    )
    .present("Cache-Control: public, max-age=86400")
    .request(&[("Cookie", ACCOUNT_COOKIE)])
    .marker("PASSIVE-MARKER-ACCOUNT-0001"),
    // --- JWT (bn-zuh1).
    Planted::new(
        "jwt-alg-none",
        "jwt.alg-none",
        "/app/passive/jwt/alg-none",
        "response-body:access_token",
        "a token whose header says alg none and has no signature",
    )
    .present("\"access_token\""),
    Planted::new(
        "jwt-long-expiry",
        "jwt.long-expiry",
        "/app/passive/jwt/long-expiry",
        "response-body:access_token",
        "a token whose exp is ten years after iat",
    )
    .present("\"access_token\""),
    Planted::new(
        "jwt-no-expiry",
        "jwt.no-expiry",
        "/app/passive/jwt/no-expiry",
        "response-body:access_token",
        "a token with no exp claim",
    )
    .present("\"access_token\""),
    Planted::new(
        "jwt-sensitive-claims",
        "jwt.sensitive-claims",
        "/app/passive/jwt/sensitive-claims",
        "response-body:access_token",
        "a token whose claims hold a password and an ID number",
    )
    .present("\"access_token\""),
    // --- CSRF (bn-zuh1).
    Planted::new(
        "csrf-form-no-token",
        "csrf.form-no-token",
        "/app/passive/csrf/transfer",
        "response-body:form",
        "a POST form with no token, next to a session cookie with no SameSite",
    )
    .present("<form method=\"post\" action=\"/app/passive/csrf/transfer\">"),
    Planted::new(
        "csrf-cookie-no-samesite",
        "cookies.no-samesite",
        "/app/passive/csrf/transfer",
        "response-cookie:sid",
        "the session cookie of the CSRF page has no SameSite (a plain cookie finding)",
    )
    .present("Set-Cookie: sid=")
    .marker(SESSION_MARKER)
    .host_wide(),
    // --- bn-nrr8: SameSite remembered across pages. Fetch the cookie's page
    // first: the form page sets nothing and its request only sends it.
    Planted::new(
        "csrf-session-bare",
        "cookies.no-samesite",
        "/app/passive/csrf/session-bare",
        "response-cookie:bare_session",
        "a session cookie with no SameSite, set on a page before the form",
    )
    .present("Set-Cookie: bare_session=")
    .marker(BARE_MARKER)
    .host_wide(),
    Planted::new(
        "csrf-later-no-token",
        "csrf.form-no-token",
        "/app/passive/csrf/later",
        "response-body:form",
        "a POST form with no token whose request sends only the session cookie an earlier page set with no SameSite (tentative)",
    )
    .request(&[("Cookie", BARE_COOKIE)])
    .present("<form method=\"post\" action=\"/app/passive/csrf/transfer\">")
    .marker(BARE_MARKER),
];

/// Every clean control: where a naive check would fire and why it must not.
pub const CLEAN: &[Clean] = &[
    Clean::new("clean-headers", "/app/passive/clean/headers",
        "no X-Frame-Options, so framing looks unprotected",
        "frame-ancestors 'none'",
        "CSP frame-ancestors is framing protection; either header is enough. Every other header is present and strong, and HSTS is a long max-age with includeSubDomains."),
    Clean::new("clean-framing-xfo", "/app/passive/clean/framing-xfo",
        "no CSP frame-ancestors, so framing looks unprotected",
        "X-Frame-Options: SAMEORIGIN",
        "X-Frame-Options is framing protection; either header is enough. The CSP has no frame-ancestors on purpose."),
    Clean::new("clean-cookies", "/app/passive/clean/cookies",
        "cookies are present; a __Host- cookie has no Domain",
        "Set-Cookie: __Host-id=",
        "sid has Secure, HttpOnly and SameSite=Strict; __Host-id has Secure, Path=/ and no Domain, so the prefix is used correctly."),
    Clean::new("clean-cors-allowlist", "/app/passive/clean/cors-allowlist",
        "Allow-Origin names an origin and Allow-Credentials is true",
        "Access-Control-Allow-Credentials: true",
        "The origin is echoed only because it is on the allowlist (and Vary: Origin is set); the same page answers any other origin with no CORS header.")
        .request(&[("Origin", ALLOWED_ORIGIN)]),
    Clean::new("clean-cors-public", "/app/passive/clean/cors-public",
        "Access-Control-Allow-Origin is *",
        "Access-Control-Allow-Origin: *",
        "A wildcard on public data without Allow-Credentials lets no cookie or login travel; only wildcard with credentials is a finding."),
    Clean::new("clean-cors-narrow", "/app/passive/clean/cors-narrow",
        "Access-Control-Allow-Methods and -Headers are present",
        "Access-Control-Allow-Methods: GET, POST",
        "A public wildcard that lists only GET and POST and one named header: no write method, no wildcard headers, no credentials."),
    Clean::new("clean-banner", "/app/passive/clean/banner",
        "a Server header is present",
        "Server: nginx",
        "The product name alone is not a version banner; nothing here tells an attacker which release to look up."),
    Clean::new("clean-error-page", "/app/passive/clean/error-page",
        "status 500",
        "Something went wrong",
        "A generic error with a correlation id: no class names, files, lines or paths. The status alone is not a leak.")
        .status(500),
    Clean::new("clean-docs-exception", "/app/passive/clean/docs-exception",
        "the words NullPointerException and Traceback",
        "NullPointerException",
        "Prose about exceptions has no stack frames: no `at pkg.Class.method(File.java:n)` and no `File \"...\", line n`."),
    Clean::new("clean-versions", "/app/passive/clean/versions",
        "dotted quads such as 1.2.3.4 and addresses that are not private",
        "1.2.3.4",
        "Four-part version numbers are not addresses; 172.32.0.1 and 192.169.1.1 are just outside RFC 1918, 10.0.0.256 is not an address, 203.0.113.7 is public documentation space."),
    Clean::new("clean-script", "/app/passive/assets/clean.js",
        "the text 'source map' appears in a comment",
        "source map",
        "No sourceMappingURL directive and no SourceMap header: the comment is prose."),
    Clean::new("clean-articles", "/app/passive/clean/articles",
        "the title starts with 'Index of'",
        "<title>Index of articles</title>",
        "An ordinary page of links, not an auto-generated listing: no Parent Directory, no size and date columns, no <pre> table."),
    Clean::new("clean-not-secrets", "/app/passive/clean/not-secrets",
        "strings shaped like AWS and GitHub keys, a 16-digit number",
        "AKIAIOSFODNN7EXAMPL",
        "Each is one character short, in the wrong case, too long for its pattern (so its word boundary fails), or a hash or id; the 16-digit number fails the Luhn check, so it is not a card."),
    Clean::new("clean-https-links", "/app/passive/clean/https-links",
        "the page contains http:// URLs",
        "<a href=\"http://example.test/\">",
        "A hyperlink to an http page is navigation, not a subresource load; every script, image and stylesheet is https or relative, so there is no mixed content."),
    Clean::new("clean-form-search", "/app/passive/clean/form-search",
        "a form with a text input, no token",
        "<form method=\"get\"",
        "A GET search form changes nothing and holds no password or card field: neither a CSRF finding nor a sensitive form over HTTP."),
    Clean::new("clean-account", "/app/passive/clean/account",
        "a personal page requested with a session cookie",
        "Cache-Control: no-store, private",
        "no-store keeps every cache from keeping it.")
        .request(&[("Cookie", ACCOUNT_COOKIE)]),
    Clean::new("clean-cache-public", "/app/passive/clean/cache-public",
        "Cache-Control: public",
        "Cache-Control: public, max-age=3600",
        "The request carries no cookie and no Authorization header and the page is the same for everyone: a public page is meant to be cached."),
    Clean::new("clean-jwt", "/app/passive/clean/jwt",
        "a JWT in a response",
        "\"access_token\"",
        "HS256, a 15-minute lifetime, claims sub, iat, exp and a role of 'user': a token alone is not a finding."),
    Clean::new("clean-jwt-docs", "/app/passive/clean/jwt-docs",
        "the text \"alg\":\"none\"",
        "\"alg\":\"none\"",
        "It is an example in prose inside a <code> element, not a token in a header, cookie or body field."),
    Clean::new("clean-csrf-token", "/app/passive/clean/csrf-token",
        "a POST form, and the host has set a cookie with no SameSite elsewhere",
        "name=\"csrf_token\"",
        "The form carries an anti-CSRF token, which is the protection; SameSite is not needed as well."),
    Clean::new("clean-csrf-samesite", "/app/passive/clean/csrf-samesite",
        "a POST form with no token",
        "SameSite=Lax",
        "The session cookie this page sets is SameSite=Lax (and HttpOnly), which is the protection."),
    // bn-nrr8: fetch session-lax before csrf-later (the catalogue order).
    Clean::new("clean-session-lax", "/app/passive/clean/session-lax",
        "a session cookie is set",
        "Set-Cookie: lax_session=",
        "HttpOnly and SameSite=Lax (no Secure: a browser ignores a Secure cookie that arrives over plain http, so it could not cover the later form): nothing to report but cookies.no-secure, and the host now has a covered session cookie."),
    Clean::new("clean-csrf-later", "/app/passive/clean/csrf-later",
        "a POST form with no token, and this response sets no SameSite cookie",
        "<form method=\"post\" action=\"/app/passive/clean/csrf-later\">",
        "The only session cookie the request sends, lax_session, was set earlier on this host with SameSite=Lax, which is the protection.")
        .request(&[("Cookie", LAX_COOKIE)]),
];

// ---------------------------------------------------------------------
// Building the responses.

/// What a page answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Out {
    /// The status.
    pub status: u16,
    /// Headers in order (duplicates allowed: `Set-Cookie`).
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: String,
}

impl Out {
    fn page(status: u16, content_type: &str, body: String) -> Self {
        let mut o = Self {
            status,
            headers: Vec::new(),
            body,
        };
        for (n, v) in [
            ("Content-Type", content_type),
            ("Content-Security-Policy", GOOD_CSP),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            (
                "Permissions-Policy",
                "camera=(), microphone=(), geolocation=()",
            ),
            (
                "Strict-Transport-Security",
                "max-age=63072000; includeSubDomains",
            ),
            ("Cache-Control", "no-store"),
        ] {
            o.headers.push((n.to_owned(), v.to_owned()));
        }
        o
    }

    fn html(body: &str) -> Self {
        Self::page(200, "text/html; charset=utf-8", body.to_owned())
    }

    /// Replace every header called `name` with one value.
    fn set(mut self, name: &str, value: &str) -> Self {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Add one header (keeps the others of the same name).
    fn add(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Take every header called `name` away.
    fn remove(mut self, name: &str) -> Self {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self
    }

    /// The status, the headers and the body as one text, for tests.
    #[must_use]
    pub fn text(&self) -> String {
        let mut t = format!("HTTP {}\n", self.status);
        for (n, v) in &self.headers {
            t.push_str(n);
            t.push_str(": ");
            t.push_str(v);
            t.push('\n');
        }
        t.push('\n');
        t.push_str(&self.body);
        t
    }
}

fn doc(title: &str, inner: &str) -> String {
    format!(
        "<!doctype html>\n<html><head><title>{title}</title></head><body>\n{inner}\n</body></html>\n"
    )
}

/// base64url without padding.
fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// HMAC-SHA-256 (RFC 2104).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&Sha256::digest(&inner));
    Sha256::digest(&outer).to_vec()
}

/// A compact JWT: `alg` `none` has an empty signature, `HS256` is signed
/// with [`JWT_KEY`].
#[must_use]
pub fn jwt(alg: &str, claims: &serde_json::Value) -> String {
    let head = b64url(json!({"alg": alg, "typ": "JWT"}).to_string().as_bytes());
    let body = b64url(claims.to_string().as_bytes());
    let signing = format!("{head}.{body}");
    let sig = if alg == "none" {
        String::new()
    } else {
        b64url(&hmac_sha256(JWT_KEY, signing.as_bytes()))
    };
    format!("{signing}.{sig}")
}

fn token_page(alg: &str, claims: &serde_json::Value) -> Out {
    let body = json!({ "access_token": jwt(alg, claims), "token_type": "Bearer" }).to_string();
    Out::page(200, "application/json", body)
}

fn index() -> Out {
    let mut links = String::new();
    for r in ROUTES
        .iter()
        .filter(|r| r.method == "GET" && r.id != "index")
    {
        let href = if r.id == "cookies_url_token" {
            format!("{}?sessionid={URL_MARKER}", r.pattern)
        } else {
            r.pattern.to_owned()
        };
        let _ = writeln!(links, "<li><a href=\"{href}\">{}</a></li>", r.pattern);
    }
    Out::html(&doc(
        "Passive testbed",
        &format!("<h1>Passive testbed</h1>\n<ul>\n{links}</ul>"),
    ))
}

fn secret_page() -> Out {
    let body = json!({
        "note": "fake fixtures: the AWS documentation example key, and a token with a wrong checksum",
        "aws_access_key_id": FAKE_AWS_KEY,
        "github_token": fake_github_token(),
    })
    .to_string();
    Out::page(200, "application/json", body)
}

const JAVA_TRACE: &str = "java.lang.NullPointerException: Cannot invoke \"Order.getTotal()\" because \"order\" is null\n\
\tat com.example.shop.OrderService.total(OrderService.java:88)\n\
\tat com.example.shop.OrderController.show(OrderController.java:41)\n\
\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:897)\n\
\tat javax.servlet.http.HttpServlet.service(HttpServlet.java:750)\n";

const PYTHON_TRACE: &str = "Traceback (most recent call last):\n\
  File \"/srv/shop/views.py\", line 42, in order_total\n\
    return render(order.total)\n\
AttributeError: 'NoneType' object has no attribute 'total'\n";

/// The response of route `id` to `req`.
#[must_use]
pub fn build(id: &str, req: &Request) -> Out {
    security(id, req)
        .or_else(|| disclosure(id))
        .or_else(|| transport(id))
        .or_else(|| tokens_and_forms(id))
        .unwrap_or_else(|| Out::page(500, "text/plain", "unrouted\n".to_owned()))
}

/// Headers, cookies and CORS (bn-3j26's pages).
fn security(id: &str, req: &Request) -> Option<Out> {
    let origin = req
        .header("origin")
        .map(|v| String::from_utf8_lossy(v).into_owned());
    Some(match id {
        "index" => index(),
        "headers_bare" => Out::html(&doc("Bare", "<p>No security headers.</p>"))
            .remove("Content-Security-Policy")
            .remove("X-Content-Type-Options")
            .remove("Referrer-Policy")
            .remove("Permissions-Policy")
            .remove("Strict-Transport-Security"),
        "headers_weak" => Out::html(&doc("Weak", "<p>Weak security headers.</p>"))
            .set(
                "Content-Security-Policy",
                "default-src * 'unsafe-inline' 'unsafe-eval'",
            )
            .set("X-Content-Type-Options", "sniff")
            .set("Referrer-Policy", "unsafe-url")
            .set("Strict-Transport-Security", "max-age=300")
            .add("X-Frame-Options", "DENY"),
        "clean_headers" => Out::html(&doc("Good headers", "<p>Every header, framing by CSP.</p>")),
        "clean_framing_xfo" => Out::html(&doc("Framing", "<p>Framing by X-Frame-Options.</p>"))
            .set(
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'self'",
            )
            .add("X-Frame-Options", "SAMEORIGIN"),
        "cookies_insecure" => Out::html(&doc("Cookie", "<p>A cookie.</p>"))
            .add("Set-Cookie", &format!("session={SESSION_MARKER}; Path=/")),
        "cookies_prefix" => Out::html(&doc("Prefixes", "<p>Cookie prefixes.</p>"))
            .add(
                "Set-Cookie",
                &format!(
                    "__Host-sid={SESSION_MARKER}; Path=/app/passive; Secure; HttpOnly; SameSite=Lax"
                ),
            )
            .add(
                "Set-Cookie",
                &format!("__Secure-tok={SESSION_MARKER}; Path=/; HttpOnly; SameSite=Lax"),
            ),
        "cookies_url_token" => Out::html(&doc(
            "URL token",
            &format!(
                "<p><a href=\"/app/passive/cookies/url-token?sessionid={URL_MARKER}\">continue</a></p>"
            ),
        )),
        "clean_cookies" => Out::html(&doc("Cookies", "<p>Correct cookies.</p>"))
            .add(
                "Set-Cookie",
                &format!("sid={SESSION_MARKER}; Path=/; Secure; HttpOnly; SameSite=Strict"),
            )
            .add(
                "Set-Cookie",
                &format!("__Host-id={SESSION_MARKER}; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ),
        _ => return cors(id, origin.as_deref()),
    })
}

/// The CORS pages of [`security`]; `origin` is the request's `Origin`.
fn cors(id: &str, origin: Option<&str>) -> Option<Out> {
    Some(match id {
        "cors_wildcard" => Out::page(200, "application/json", "{\"data\":\"account\"}".to_owned())
            .add("Access-Control-Allow-Origin", "*")
            .add("Access-Control-Allow-Credentials", "true"),
        "cors_null" => Out::page(200, "application/json", "{\"data\":\"account\"}".to_owned())
            .add("Access-Control-Allow-Origin", "null")
            .add("Access-Control-Allow-Credentials", "true"),
        "cors_reflect" => {
            let mut o = Out::page(200, "application/json", "{\"data\":\"account\"}".to_owned());
            if let Some(origin) = &origin {
                o = o
                    .add("Access-Control-Allow-Origin", origin)
                    .add("Access-Control-Allow-Credentials", "true");
            }
            o
        }
        "cors_broad" => Out::page(
            200,
            "application/json",
            "{\"data\":\"catalogue\"}".to_owned(),
        )
        .add("Access-Control-Allow-Origin", "*")
        .add("Access-Control-Allow-Methods", "GET, PUT, DELETE, PATCH")
        .add("Access-Control-Allow-Headers", "content-type"),
        "clean_cors_narrow" => Out::page(
            200,
            "application/json",
            "{\"data\":\"catalogue\"}".to_owned(),
        )
        .add("Access-Control-Allow-Origin", "*")
        .add("Access-Control-Allow-Methods", "GET, POST")
        .add("Access-Control-Allow-Headers", "content-type"),
        "clean_cors_allowlist" => {
            let mut o = Out::page(200, "application/json", "{\"data\":\"account\"}".to_owned())
                .add("Vary", "Origin");
            if origin == Some(ALLOWED_ORIGIN) {
                o = o
                    .add("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
                    .add("Access-Control-Allow-Credentials", "true");
            }
            o
        }
        "clean_cors_public" => Out::page(
            200,
            "application/json",
            "{\"data\":\"public catalogue\"}".to_owned(),
        )
        .add("Access-Control-Allow-Origin", "*"),
        _ => return None,
    })
}

/// Information disclosure (bn-3cr6's pages).
fn disclosure(id: &str) -> Option<Out> {
    Some(match id {
        "disclosure_banner" => Out::html(&doc("Banner", "<p>Banners.</p>"))
            .add("Server", "Apache/2.4.29 (Ubuntu)")
            .add("X-Powered-By", "PHP/5.6.40")
            .add("X-AspNet-Version", "4.0.30319"),
        "clean_banner" => Out::html(&doc("Banner", "<p>A banner with no version.</p>"))
            .add("Server", "nginx"),
        "disclosure_stack" => Out::page(
            500,
            "text/html; charset=utf-8",
            doc("Error", &format!("<h1>Server Error</h1>\n<pre>{JAVA_TRACE}\n{PYTHON_TRACE}</pre>")),
        ),
        "clean_error_page" => Out::page(
            500,
            "text/html; charset=utf-8",
            doc("Error", "<h1>Something went wrong</h1>\n<p>Please try again. Quote reference 7f3a9c in a support request.</p>"),
        ),
        "clean_docs_exception" => Out::html(&doc(
            "Handling exceptions",
            "<h1>Handling exceptions</h1>\n<p>A NullPointerException is thrown when code uses a null reference. A Python Traceback lists the calls that led to the error. Catch both near the boundary and log a correlation id.</p>",
        )),
        "disclosure_ip" => Out::page(
            502,
            "application/json",
            json!({"error": "upstream timeout", "upstream": "10.12.0.7:8080", "replica": "192.168.1.20", "cache": "172.16.4.9", "debug": "127.0.0.1"}).to_string(),
        ),
        "clean_versions" => Out::html(&doc(
            "Changelog",
            "<h1>Changelog</h1>\n<ul>\n<li>1.2.3.4 - first release</li>\n<li>2.0.1.7 - fixes</li>\n<li>4.17.21.3 - dependency bump</li>\n</ul>\n<p>Servers: 172.32.0.1, 192.169.1.1, 203.0.113.7, and the typo 10.0.0.256.</p>",
        )),
        "asset_app_js" => Out::page(
            200,
            "text/javascript",
            "function total(o){return o.qty*o.price}\n//# sourceMappingURL=app.js.map\n".to_owned(),
        ),
        "asset_app_map" => Out::page(
            200,
            "application/json",
            json!({"version": 3, "file": "app.js", "sources": ["src/total.ts"], "sourcesContent": ["export const total = (o: Order) => o.qty * o.price;\n"], "names": [], "mappings": "AAAA"}).to_string(),
        ),
        "asset_clean_js" => Out::page(
            200,
            "text/javascript",
            "// Build notes: no source map is published for this file.\nfunction greet(n){return 'hi '+n}\n".to_owned(),
        ),
        "files_listing" => Out::html(
            "<!doctype html>\n<html><head><title>Index of /app/passive/files</title></head><body>\n<h1>Index of /app/passive/files</h1>\n<pre><a href=\"?C=N;O=D\">Name</a>                    <a href=\"?C=M;O=A\">Last modified</a>      <a href=\"?C=S;O=A\">Size</a>\n<hr><a href=\"/app/passive/\">Parent Directory</a>                             -\n<a href=\"report-2024.pdf\">report-2024.pdf</a>      2024-03-02 10:14  1.2M\n<a href=\"notes.txt\">notes.txt</a>            2024-03-02 10:15  4.0K\n<hr></pre>\n</body></html>\n",
        ),
        "clean_articles" => Out::html(&doc(
            "Index of articles",
            "<h1>Index of articles</h1>\n<ul>\n<li><a href=\"/app/passive/clean/docs-exception\">Handling exceptions</a></li>\n<li><a href=\"/app/passive/clean/versions\">Changelog</a></li>\n</ul>",
        )),
        "disclosure_secret" => secret_page(),
        "clean_not_secrets" => Out::html(&doc(
            "Not secrets",
            "<p>short: AKIAIOSFODNN7EXAMPL</p>\n<p>lower case: akiaiosfodnn7example</p>\n<p>too long: AKIAIOSFODNN7EXAMPLEXTRA</p>\n<p>short token: ghp_FAKE</p>\n<p>commit: 4b825dc642cb6eb9a060e54bf8d69288fbee4904</p>\n<p>id: 123e4567-e89b-12d3-a456-426614174000</p>\n<p>number: 4111 1111 1111 1112</p>",
        )),
        _ => return None,
    })
}

/// Transport (bn-3cr6's pages).
fn transport(id: &str) -> Option<Out> {
    Some(match id {
        "transport_mixed" => Out::html(&doc(
            "Mixed content",
            "<script src=\"http://cdn.teapot-testbed.invalid/lib.js\"></script>\n<img src=\"http://cdn.teapot-testbed.invalid/logo.png\">",
        )),
        "clean_https_links" => Out::html(&doc(
            "Links",
            "<script src=\"https://cdn.teapot-testbed.invalid/lib.js\"></script>\n<img src=\"/static/logo.png\">\n<p><a href=\"http://example.test/\">An http page</a></p>",
        )),
        "transport_login" => Out::html(&doc(
            "Sign in",
            "<form method=\"post\" action=\"http://login.teapot-testbed.invalid/signin\">\n<input name=\"user\"><input type=\"password\" name=\"pass\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"fixture-token-1\">\n<button>Sign in</button></form>",
        )),
        "clean_form_search" => Out::html(&doc(
            "Search",
            "<form method=\"get\" action=\"/app/passive/clean/form-search\"><input name=\"q\"><button>Search</button></form>",
        )),
        "transport_account" => Out::html(&doc(
            "Account",
            "<h1>Your account</h1>\n<p>Name: Alice Example</p>",
        ))
        .set("Cache-Control", "public, max-age=86400"),
        "clean_account" => Out::html(&doc(
            "Account",
            "<h1>Your account</h1>\n<p>Name: Alice Example</p>",
        ))
        .set("Cache-Control", "no-store, private"),
        "clean_cache_public" => Out::html(&doc("Public", "<p>The same for everyone.</p>"))
            .set("Cache-Control", "public, max-age=3600"),
        _ => return None,
    })
}

/// JWT and CSRF (bn-zuh1's pages).
fn tokens_and_forms(id: &str) -> Option<Out> {
    Some(match id {
        "jwt_none" => token_page(
            "none",
            &json!({"sub": "alice", "iat": JWT_IAT, "exp": JWT_IAT + 900}),
        ),
        "jwt_long" => token_page(
            "HS256",
            &json!({"sub": "alice", "iat": JWT_IAT, "exp": JWT_IAT + 315_360_000}),
        ),
        "jwt_no_exp" => token_page("HS256", &json!({"sub": "alice", "iat": JWT_IAT})),
        "jwt_claims" => token_page(
            "HS256",
            &json!({"sub": "alice", "iat": JWT_IAT, "exp": JWT_IAT + 900, "password": PASSWORD_MARKER, "ssn": "000-00-0000"}),
        ),
        "clean_jwt" => token_page(
            "HS256",
            &json!({"sub": "alice", "role": "user", "iat": JWT_IAT, "exp": JWT_IAT + 900}),
        ),
        "clean_jwt_docs" => Out::html(&doc(
            "Token guide",
            "<p>Never accept a token whose header is <code>{\"alg\":\"none\"}</code>.</p>",
        )),
        "csrf_form" => Out::html(&doc(
            "Transfer",
            "<form method=\"post\" action=\"/app/passive/csrf/transfer\">\n<input name=\"to\"><input name=\"amount\">\n<button>Send</button></form>",
        ))
        // No Secure (bn-g3fx): over plain http a browser ignores a Secure
        // cookie, so it would never ride a forged request and the form would
        // be no CSRF finding. The cookie's no-secure finding is the host's
        // `sid` row (judged once per host).
        .add("Set-Cookie", &format!("sid={SESSION_MARKER}; Path=/; HttpOnly")),
        "csrf_post" => Out::page(200, "text/plain", "transfer accepted (fixture; nothing happens)\n".to_owned()),
        "clean_csrf_token" => Out::html(&doc(
            "Comment",
            "<form method=\"post\" action=\"/app/passive/csrf/transfer\">\n<input name=\"comment\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"fixture-token-2\">\n<button>Post</button></form>",
        )),
        // No Secure: a browser ignores a Secure cookie that arrives over plain
        // http, so it could not cover this page (bn-g3fx). The pack still
        // reports the cookie as cookies.no-secure, which is true over http.
        "clean_csrf_samesite" => Out::html(&doc(
            "Comment",
            "<form method=\"post\" action=\"/app/passive/clean/csrf-samesite\">\n<input name=\"comment\">\n<button>Post</button></form>",
        ))
        .add("Set-Cookie", &format!("sid={SESSION_MARKER}; Path=/; HttpOnly; SameSite=Lax")),
        "clean_session_lax" => Out::html(&doc("Welcome", "<p>Signed in.</p>"))
            .add("Set-Cookie", &format!("lax_session={LAX_MARKER}; Path=/; HttpOnly; SameSite=Lax")),
        "csrf_session_bare" => Out::html(&doc("Welcome", "<p>Signed in.</p>"))
            // No Secure, for the same reason as `csrf_form`.
            .add("Set-Cookie", &format!("bare_session={BARE_MARKER}; Path=/; HttpOnly")),
        "csrf_later" => Out::html(&doc(
            "Transfer",
            "<form method=\"post\" action=\"/app/passive/csrf/transfer\">\n<input name=\"to\"><input name=\"amount\">\n<button>Send</button></form>",
        )),
        // SameSite cover is judged only for a form that posts to its own page
        // (or an ancestor): the request then shows every cookie that applies
        // (bn-g3fx), so the controls post to themselves.
        "clean_csrf_later" => Out::html(&doc(
            "Transfer",
            "<form method=\"post\" action=\"/app/passive/clean/csrf-later\">\n<input name=\"to\"><input name=\"amount\">\n<button>Send</button></form>",
        )),
        _ => return None,
    })
}

/// Serve the section's routes.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    if req.method == "POST" {
        conn.read_body(req, true).await?;
    }
    let out = build(call.id, req);
    let headers: Vec<(&str, &str)> = out
        .headers
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    conn.respond(req, out.status, &headers, out.body.as_bytes())
        .await
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::many_single_char_names,
    clippy::format_push_string,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::manual_contains,
    reason = "test code: the plain asserts and short names read best here"
)]
mod tests {
    use super::super::router::{documented_rows, groups, match_pattern};
    use super::*;
    use crate::catalogue::{self, Scheme};

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
        let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: testbed\r\n");
        for (n, v) in headers {
            raw.push_str(&format!("{n}: {v}\r\n"));
        }
        raw.push_str("\r\n");
        Request::parse(raw.as_bytes())
            .expect("parse")
            .expect("whole")
            .0
    }

    fn call(method: &str, target: &str, headers: &[(&str, &str)]) -> Out {
        let req = request(method, target, headers);
        let route = ROUTES
            .iter()
            .find(|r| r.method == method && match_pattern(r.pattern, &req.path).is_some())
            .unwrap_or_else(|| panic!("no route {method} {target}"));
        build(route.id, &req)
    }

    fn header<'a>(o: &'a Out, name: &str) -> Vec<&'a str> {
        o.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("passive.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }

    #[test]
    fn routes_are_in_the_group_list_and_unique() {
        assert!(groups().iter().any(|g| *g == ROUTES));
        let mut ids: Vec<_> = ROUTES.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n);
        for r in ROUTES {
            assert!(r.pattern.starts_with("/app/passive/"), "{}", r.pattern);
            assert!(!r.test_only());
        }
    }

    #[test]
    fn every_route_has_a_handler_and_every_page_is_catalogued() {
        for r in ROUTES {
            let o = build(r.id, &request(r.method, r.pattern, &[]));
            assert_ne!(o.body, "unrouted\n", "{}", r.id);
        }
        // Every route but the index and the POST target is a row of the
        // catalogue (planted or clean), so no page is unaccounted for.
        let rows: Vec<(&str, &str)> = EXPECTED
            .iter()
            .map(|p| (p.method, p.path))
            .chain(CLEAN.iter().map(|c| (c.method, c.path)))
            .collect();
        for r in ROUTES
            .iter()
            .filter(|r| r.id != "index" && r.id != "csrf_post")
        {
            assert!(
                rows.iter().any(|(m, p)| {
                    let path = p.split('?').next().unwrap_or(p);
                    *m == r.method && match_pattern(r.pattern, path).is_some()
                }),
                "{} {} is in no catalogue row",
                r.method,
                r.pattern
            );
        }
    }

    #[test]
    fn index_links_every_get_page_and_nothing_else_links_here() {
        let o = call("GET", "/app/passive/", &[]);
        for r in ROUTES
            .iter()
            .filter(|r| r.method == "GET" && r.id != "index")
        {
            assert!(
                o.body.contains(&format!("href=\"{}", r.pattern)),
                "{}",
                r.pattern
            );
        }
        // The crawl-visible pages of M4 never name this section.
        for text in [include_str!("auth.rs"), include_str!("spa.rs")] {
            let page_links = text.matches("href=\"/app/passive").count();
            assert_eq!(page_links, 0);
        }
    }

    #[test]
    fn every_planted_row_shows_its_issue() {
        for p in EXPECTED {
            let o = call(p.method, p.path, p.request);
            assert_eq!(o.status, p.status, "{}", p.key);
            let text = o.text();
            if !p.present.is_empty() {
                assert!(text.contains(p.present), "{}: {}", p.key, p.present);
            }
            if !p.absent.is_empty() {
                assert!(
                    header(&o, p.absent).is_empty(),
                    "{}: {} is present",
                    p.key,
                    p.absent
                );
            }
            if !p.marker.is_empty() && p.key != "cookie-session-in-url" {
                assert!(
                    text.contains(p.marker) || p.request.iter().any(|(_, v)| v.contains(p.marker)),
                    "{}",
                    p.key
                );
            }
        }
    }

    #[test]
    fn every_clean_row_has_its_trap_and_nothing_wrong() {
        for c in CLEAN {
            let o = call(c.method, c.path, c.request);
            assert_eq!(o.status, c.status, "{}", c.key);
            assert!(o.text().contains(c.trap), "{}: no trap {}", c.key, c.trap);
            assert!(!c.why.is_empty() && !c.naive.is_empty(), "{}", c.key);
        }
    }

    #[test]
    fn the_catalogue_chain_holds_this_group() {
        let all = catalogue::expected();
        assert!(EXPECTED.iter().all(|p| all.iter().any(|a| a.key == p.key)));
        assert!(
            CLEAN
                .iter()
                .all(|c| catalogue::clean().iter().any(|a| a.key == c.key))
        );
        let families: std::collections::BTreeSet<_> =
            EXPECTED.iter().map(Planted::family).collect();
        assert_eq!(
            families.into_iter().collect::<Vec<_>>(),
            [
                "cookies",
                "cors",
                "csrf",
                "disclosure",
                "headers",
                "jwt",
                "transport"
            ]
        );
    }

    /// Plan 3.3's passive list: every item has a planted row.
    #[test]
    fn every_item_of_plan_3_3_is_planted_and_judged() {
        let has = |check: &str| EXPECTED.iter().any(|p| p.check == check);
        for check in [
            "headers.csp-missing",
            "headers.csp-weak",
            "headers.hsts-missing",
            "headers.hsts-weak",
            "headers.content-type-options-missing",
            "headers.framing-missing",
            "headers.referrer-policy-missing",
            "headers.permissions-policy-missing",
            "cookies.no-secure",
            "cookies.no-httponly",
            "cookies.no-samesite",
            "cookies.host-prefix",
            "cookies.secure-prefix",
            "cookies.session-in-url",
            "cors.wildcard-credentials",
            "cors.null-origin",
            "disclosure.server-banner",
            "disclosure.stack-trace",
            "disclosure.internal-ip",
            "disclosure.source-map",
            "disclosure.directory-listing",
            "disclosure.secret-aws-access-key",
            "transport.mixed-content",
            "transport.form-http",
            "transport.cacheable-auth",
            "jwt.alg-none",
            "jwt.long-expiry",
            "jwt.no-expiry",
            "jwt.sensitive-claims",
            "csrf.form-no-token",
        ] {
            assert!(has(check), "{check}");
        }
    }

    #[test]
    fn https_only_rows_are_the_hsts_and_mixed_content_ones() {
        let mut keys: Vec<_> = EXPECTED
            .iter()
            .filter(|p| p.scheme == Scheme::HttpsOnly)
            .map(|p| p.key)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["hsts-missing", "hsts-weak", "mixed-content"]);
    }

    #[test]
    fn good_pages_send_the_whole_set_and_no_server_header() {
        for r in ROUTES
            .iter()
            .filter(|r| r.id == "clean_headers" || r.id == "csrf_form")
        {
            let o = build(r.id, &request(r.method, r.pattern, &[]));
            for h in [
                "Content-Security-Policy",
                "X-Content-Type-Options",
                "Referrer-Policy",
                "Permissions-Policy",
                "Strict-Transport-Security",
            ] {
                assert_eq!(header(&o, h).len(), 1, "{} {h}", r.id);
            }
            assert!(header(&o, "Server").is_empty());
            assert!(header(&o, "X-Powered-By").is_empty());
        }
        let o = call("GET", "/app/passive/clean/headers", &[]);
        assert!(header(&o, "Content-Security-Policy")[0].contains("frame-ancestors 'none'"));
        assert!(header(&o, "X-Frame-Options").is_empty());
        let o = call("GET", "/app/passive/clean/framing-xfo", &[]);
        assert!(!header(&o, "Content-Security-Policy")[0].contains("frame-ancestors"));
        assert_eq!(header(&o, "X-Frame-Options"), ["SAMEORIGIN"]);
    }

    #[test]
    fn the_cors_allowlist_echoes_only_the_allowed_origin() {
        let p = "/app/passive/clean/cors-allowlist";
        let o = call("GET", p, &[("Origin", ALLOWED_ORIGIN)]);
        assert_eq!(header(&o, "Access-Control-Allow-Origin"), [ALLOWED_ORIGIN]);
        for other in [
            vec![("Origin", "http://evil.test")],
            vec![("Origin", "null")],
            vec![],
        ] {
            let o = call("GET", p, &other);
            assert!(
                header(&o, "Access-Control-Allow-Origin").is_empty(),
                "{other:?}"
            );
            assert!(header(&o, "Access-Control-Allow-Credentials").is_empty());
            assert_eq!(header(&o, "Vary"), ["Origin"]);
        }
    }

    #[test]
    fn the_account_pages_cache_by_page_not_by_request() {
        let planted = call(
            "GET",
            "/app/passive/transport/account",
            &[("Cookie", ACCOUNT_COOKIE)],
        );
        assert_eq!(header(&planted, "Cache-Control"), ["public, max-age=86400"]);
        let clean = call(
            "GET",
            "/app/passive/clean/account",
            &[("Cookie", ACCOUNT_COOKIE)],
        );
        assert_eq!(header(&clean, "Cache-Control"), ["no-store, private"]);
    }

    fn decode_b64url(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc = 0u32;
        let mut bits = 0;
        for c in s.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => panic!("not base64url"),
            };
            acc = (acc << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xff).expect("byte"));
            }
        }
        out
    }

    fn token_of(path: &str) -> (serde_json::Value, serde_json::Value, String) {
        let o = call("GET", path, &[]);
        let v: serde_json::Value = serde_json::from_str(&o.body).expect("json");
        let t = v["access_token"].as_str().expect("token").to_owned();
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts.len(), 3, "{t}");
        let h = serde_json::from_slice(&decode_b64url(parts[0])).expect("header");
        let c = serde_json::from_slice(&decode_b64url(parts[1])).expect("claims");
        (h, c, parts[2].to_owned())
    }

    #[test]
    fn the_tokens_are_what_the_rows_say() {
        let (h, c, sig) = token_of("/app/passive/jwt/alg-none");
        assert_eq!(h["alg"], "none");
        assert!(sig.is_empty());
        assert!(c["exp"].is_u64());

        let (h, c, sig) = token_of("/app/passive/jwt/long-expiry");
        assert_eq!(h["alg"], "HS256");
        assert!(!sig.is_empty());
        let life = c["exp"].as_u64().expect("exp") - c["iat"].as_u64().expect("iat");
        assert_eq!(life, 10 * 365 * 24 * 3600);

        let (_, c, _) = token_of("/app/passive/jwt/no-expiry");
        assert!(c.get("exp").is_none());

        let (_, c, _) = token_of("/app/passive/jwt/sensitive-claims");
        assert_eq!(c["password"], PASSWORD_MARKER);
        assert!(c.get("ssn").is_some());

        let (h, c, _) = token_of("/app/passive/clean/jwt");
        assert_eq!(h["alg"], "HS256");
        assert_eq!(
            c["exp"].as_u64().expect("exp") - c["iat"].as_u64().expect("iat"),
            900
        );
        for k in c.as_object().expect("object").keys() {
            assert!(["sub", "role", "iat", "exp"].contains(&k.as_str()), "{k}");
        }
    }

    #[test]
    fn hmac_and_base64url_match_known_answers() {
        // RFC 4231 test case 2.
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex = mac.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for b in data {
            crc ^= u32::from(*b);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn base62_6(mut n: u32) -> String {
        const A: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut out = [b'0'; 6];
        for slot in out.iter_mut().rev() {
            *slot = A[(n % 62) as usize];
            n /= 62;
        }
        String::from_utf8(out.to_vec()).expect("ascii")
    }

    #[test]
    fn the_fake_secrets_are_not_valid_credentials() {
        // GitHub's token format: ghp_ + 30 characters + base-62 CRC-32 of
        // those 30, six characters. The fixture's checksum is wrong.
        let t = fake_github_token();
        let body = t.strip_prefix("ghp_").expect("prefix");
        let (chars, check) = body.split_at(30);
        assert_eq!(chars, FAKE_GITHUB_BODY);
        assert_ne!(
            check,
            base62_6(crc32(chars.as_bytes())),
            "checksum must fail"
        );
        // Sanity: the checker accepts a correctly built token.
        let good = format!("{chars}{}", base62_6(crc32(chars.as_bytes())));
        assert_eq!(good.len(), 36);
        // The AWS key is the documented example, which AWS never issued.
        assert!(FAKE_AWS_KEY.starts_with("AKIA") && FAKE_AWS_KEY.ends_with("EXAMPLE"));
        // The source holds no complete GitHub-style token.
        assert!(!include_str!("passive.rs").contains(&format!(
            "{}{}",
            "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFA", "000000"
        )));
    }

    #[test]
    fn the_secret_page_has_both_fakes() {
        let o = call("GET", "/app/passive/disclosure/secret", &[]);
        assert!(o.body.contains(FAKE_AWS_KEY));
        assert!(o.body.contains(&fake_github_token()));
    }

    #[test]
    fn the_look_alikes_are_not_secrets() {
        // None of the clean page's strings is a whole key: the AWS shape needs
        // exactly 16 characters after the prefix with word boundaries.
        let o = call("GET", "/app/passive/clean/not-secrets", &[]);
        for word in o.body.split(|c: char| !c.is_ascii_alphanumeric()) {
            if word.starts_with("AKIA") {
                assert_ne!(word.len(), 20, "{word}");
            }
            if word.starts_with("ghp_") {
                assert!(word.len() < 36, "{word}");
            }
        }
        // The card-like number fails the Luhn check.
        let digits: Vec<u32> = "4111111111111112"
            .chars()
            .filter_map(|c| c.to_digit(10))
            .collect();
        let sum: u32 = digits
            .iter()
            .rev()
            .enumerate()
            .map(|(i, d)| {
                if i % 2 == 1 {
                    let x = d * 2;
                    if x > 9 { x - 9 } else { x }
                } else {
                    *d
                }
            })
            .sum();
        assert_ne!(sum % 10, 0);
        assert!(o.body.contains("4111 1111 1111 1112"));
    }

    #[test]
    fn the_internal_addresses_are_private_and_the_look_alikes_are_not() {
        let o = call("GET", "/app/passive/disclosure/internal-ip", &[]);
        for a in ["10.12.0.7", "192.168.1.20", "172.16.4.9", "127.0.0.1"] {
            assert!(o.body.contains(a), "{a}");
        }
        let c = call("GET", "/app/passive/clean/versions", &[]);
        for a in ["192.168.", "172.16.", "127.", "10.12."] {
            assert!(!c.body.contains(a), "{a}");
        }
        assert!(c.body.contains("10.0.0.256"));
    }

    #[test]
    fn the_csrf_pages_differ_in_exactly_the_protection() {
        let bad = call("GET", "/app/passive/csrf/transfer", &[]);
        assert!(!bad.body.contains("csrf_token"));
        assert!(header(&bad, "Set-Cookie")[0].starts_with("sid="));
        assert!(!header(&bad, "Set-Cookie")[0].contains("SameSite"));
        let tok = call("GET", "/app/passive/clean/csrf-token", &[]);
        assert!(tok.body.contains("name=\"csrf_token\""));
        assert!(header(&tok, "Set-Cookie").is_empty());
        let same = call("GET", "/app/passive/clean/csrf-samesite", &[]);
        assert!(!same.body.contains("csrf_token"));
        assert!(header(&same, "Set-Cookie")[0].contains("SameSite=Lax"));
        let post = call("POST", "/app/passive/csrf/transfer", &[]);
        assert_eq!(post.status, 200);
    }

    #[test]
    fn nothing_here_names_a_real_host() {
        for r in ROUTES.iter().filter(|r| r.method == "GET") {
            let o = build(r.id, &request(r.method, r.pattern, &[]));
            for host in o
                .body
                .split("://")
                .skip(1)
                .map(|s| s.split(['/', '"', '\'', '<', ' ']).next().unwrap_or(""))
            {
                assert!(
                    host.ends_with(".invalid")
                        || host.ends_with(".test")
                        || host.starts_with("127.")
                        || host.is_empty(),
                    "{} names {host}",
                    r.id
                );
            }
        }
    }
}
