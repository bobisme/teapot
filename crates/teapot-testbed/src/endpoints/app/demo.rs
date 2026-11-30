//! bn-3pxi: Loopback-only demo landing and tour targets.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/demo` | Landing page linking the bundled practice areas |

use std::io;

use super::router::{AppRoute, Call};
use crate::server::{Conn, Next, Request, Stream};

/// Demo routes.
pub const ROUTES: &[AppRoute] = &[AppRoute::new(
    "GET",
    "/app/demo",
    "demo",
    "landing page linking the bundled practice areas",
)];

const HTML: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");
const BODY: &[u8] = br#"<!doctype html>
<html lang="en"><meta charset="utf-8"><title>teapot demo</title>
<h1>teapot practice app</h1>
<p>This deliberately vulnerable app is listening on loopback only.</p>
<ul>
<li><a href="/app/home">Browse the application</a></li>
<li><a href="/app/login">Try the login</a></li>
<li>Exercise the coupon race with <code>POST /app/race/coupon/tour/redeem</code></li>
</ul>
</html>
"#;

/// Serve the landing page.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    match call.id {
        "demo" => conn.respond(req, 200, &[HTML], BODY).await,
        _ => conn.respond(req, 500, &[], b"unrouted\n").await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link on the landing page must reach a registered GET route, so a
    /// renamed or removed page is caught here and not by a reader (bn-2o3m).
    #[test]
    fn landing_page_links_reach_registered_routes() {
        let html = std::str::from_utf8(BODY).expect("utf8");
        let hrefs: Vec<&str> = html
            .split("href=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        assert!(hrefs.len() >= 2, "{hrefs:?}");
        for href in hrefs {
            let path = href.split(['?', '#']).next().unwrap_or(href);
            let found = super::super::router::groups()
                .into_iter()
                .flatten()
                .any(|r| {
                    r.method == "GET"
                        && super::super::router::match_pattern(r.pattern, path).is_some()
                });
            assert!(
                found,
                "the landing page links to {href}, which no GET route serves"
            );
        }
    }

    #[test]
    fn doc_table_matches_routes() {
        let documented = super::super::router::documented_rows(include_str!("demo.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }
}
