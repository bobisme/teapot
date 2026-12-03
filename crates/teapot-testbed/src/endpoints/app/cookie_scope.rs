//! Cookie-scope fixtures for the passive CSRF check (bn-g3fx).
//!
//! Owner: bn-g3fx. Kept apart from `passive.rs` so the section's catalogue
//! of planted and clean pages does not change.
//!
//! The CSRF check remembers, per host, which session cookies `SameSite`
//! covers. These pages let a lab test prove that the memory is shared
//! between flows and that a cookie the browser would refuse is never
//! remembered as a cover: fetch one of the two cookie pages, then the form
//! with a `Cookie: sid=...` header.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/cookie-scope/rejected` | sets `sid=decoy; Domain=evil.example; Path=/; SameSite=Strict`: a Domain the testbed host is not under, so a browser stores nothing |
//! | `GET /app/cookie-scope/public-suffix` | sets `sid=decoy; Domain=com; Path=/; SameSite=Strict`: a parent domain, never trusted as cover |
//! | `GET /app/cookie-scope/secure` | sets `sid=decoy; Secure; Path=/; SameSite=Strict`: a Secure cookie from a plain-http page, which covers nothing there |
//! | `GET /app/cookie-scope/expired` | sets `sid=decoy` with an `Expires` one day before the request (an RFC 6265 date) and `SameSite=Strict` |
//! | `GET /app/cookie-scope/short` | sets `sid=short; Path=/; Max-Age=1; SameSite=Strict`: a cover that the browser drops a second later |
//! | `GET /app/cookie-scope/valid` | sets `sid=valid; Path=/; SameSite=Strict`: a real Strict session cookie for the host |
//! | `GET /app/cookie-scope/form` | a POST form with no anti-forgery token that sets nothing; asked with `Cookie: sid=...` |
//! | `GET /app/cookie-scope/form-https` | the same form, posting to an absolute `https://127.0.0.1` action |
//! | `GET /app/cookie-scope/form-relative` | the same form, posting to a scheme-relative `//127.0.0.1` action |
//! | `GET /app/cookie-scope/huge-form` | 600 KiB of filler, then a POST form with no token: past a 512 KiB `checks.passive-body` |
//! | `GET /app/cookie-scope/huge-ip` | 1.2 MiB of filler with no address, then a private address: past the default 1 MiB `checks.passive-body` |

use std::io;

use super::auth::Out;
use super::router::{AppRoute, Call};
use crate::server::{Conn, Next, Request, Stream};

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/cookie-scope/rejected",
        "rejected",
        "sets a Strict session cookie for a Domain the host is not under",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/public-suffix",
        "public_suffix",
        "sets a Strict session cookie for a parent domain",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/secure",
        "secure",
        "sets a Secure Strict session cookie from a plain-http page",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/expired",
        "expired",
        "sets a Strict session cookie that expired a day ago",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/short",
        "short",
        "sets a Strict session cookie that lives one second",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/valid",
        "valid",
        "sets a Strict session cookie for the host",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/form",
        "form",
        "a POST form with no token, setting nothing",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/form-https",
        "form_https",
        "the same form, posting to an absolute https action",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/form-relative",
        "form_relative",
        "the same form, posting to a scheme-relative action",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/huge-form",
        "huge_form",
        "600 KiB of filler, then a form with no token",
    ),
    AppRoute::new(
        "GET",
        "/app/cookie-scope/huge-ip",
        "huge_ip",
        "1.2 MiB of filler, then a private address",
    ),
];

const FORM: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Transfer</title></head><body>\n<form method=\"post\" action=\"/app/cookie-scope/form\">\n<input name=\"to\"><input name=\"amount\">\n<button>Send</button></form>\n</body></html>\n";

const PAGE: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Welcome</title></head><body><p>Signed in.</p></body></html>\n";

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An RFC 1123 date (`Wed, 18 Nov 2026 10:00:00 GMT`) for epoch seconds.
fn http_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rest = secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        DAYS[usize::try_from(days.rem_euclid(7)).unwrap_or(0)],
        MONTHS[usize::try_from(month - 1).unwrap_or(0)],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// The answer for matched route `call`.
#[must_use]
pub fn handle(call: &Call) -> Out {
    match call.id {
        "rejected" => Out::html(200, PAGE).with_header(
            "Set-Cookie",
            "sid=decoy; Domain=evil.example; Path=/; SameSite=Strict".to_owned(),
        ),
        "public_suffix" => Out::html(200, PAGE).with_header(
            "Set-Cookie",
            "sid=decoy; Domain=com; Path=/; SameSite=Strict".to_owned(),
        ),
        "secure" => Out::html(200, PAGE).with_header(
            "Set-Cookie",
            "sid=decoy; Secure; Path=/; SameSite=Strict".to_owned(),
        ),
        "expired" => Out::html(200, PAGE).with_header(
            "Set-Cookie",
            format!(
                "sid=decoy; Expires={}; Path=/; SameSite=Strict",
                http_date(now_secs().saturating_sub(86_400))
            ),
        ),
        "short" => Out::html(200, PAGE).with_header(
            "Set-Cookie",
            "sid=short; Path=/; Max-Age=1; SameSite=Strict".to_owned(),
        ),
        "valid" => Out::html(200, PAGE).with_header(
            "Set-Cookie",
            "sid=valid; Path=/; SameSite=Strict".to_owned(),
        ),
        "form" => Out::html(200, FORM),
        "form_https" => Out::html(
            200,
            &FORM.replace(
                "action=\"/app/cookie-scope/form\"",
                "action=\"https://127.0.0.1/app/cookie-scope/form-https\"",
            ),
        ),
        "form_relative" => Out::html(
            200,
            &FORM.replace(
                "action=\"/app/cookie-scope/form\"",
                "action=\"//127.0.0.1/app/cookie-scope/form-relative\"",
            ),
        ),
        // The marker sits after the byte a passive check is given.
        "huge_form" => Out::html(
            200,
            &format!(
                "<!doctype html>\n<html><body>{}{}</body></html>\n",
                "<p>x</p>".repeat(75_000),
                "<form method=\"post\" action=\"/app/cookie-scope/huge-form\"><input name=\"to\"><input name=\"amount\"></form>"
            ),
        ),
        "huge_ip" => Out::html(
            200,
            &format!(
                "<!doctype html>\n<html><body>{}<p>upstream 10.9.8.7</p></body></html>\n",
                "<p>x</p>".repeat(160_000)
            ),
        ),
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let out = handle(call);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::*;

    #[test]
    fn http_date_is_rfc_1123() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(1_795_083_600), "Thu, 19 Nov 2026 10:20:00 GMT");
    }

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("cookie_scope.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }
}
