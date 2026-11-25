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
<li><a href="/app/">Browse the application</a></li>
<li><a href="/app/login">Try the login</a></li>
<li><a href="/app/vuln/xss/html?page=1">Inspect a planted issue</a></li>
<li><a href="/app/race/coupon">Exercise the coupon race</a></li>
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
