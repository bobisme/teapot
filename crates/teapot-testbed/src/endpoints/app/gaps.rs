//! Fixtures for the third-party validation gaps G5 to G8 (bn-35jk).
//!
//! They cover the redirect allow-list bypass, deeper traversal with its
//! evasion forms, an Express HTML stack trace, and the directory listings of
//! `serve-index` and IIS. Each planted page has a clean twin that must stay
//! silent.
//!
//! Everything is simulated, as in `active.rs`: no file system call is made
//! (the tree is [`crate::endpoints::app::active::sim::FILES`] plus one
//! readme per base directory), and a redirect only writes a `Location`.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/gaps/redirect/contains` | PLANTED allow-list bypass (`to`): redirects to any value that CONTAINS the allowed URL ([`ALLOWED`]), `406` otherwise |
//! | `GET /app/gaps/redirect/strict` | Control: redirects only to a value equal to [`ALLOWED`], `406` otherwise |
//! | `GET /app/gaps/files/deep` | PLANTED traversal (`file`): the base is five levels below the root, an absolute name is refused |
//! | `GET /app/gaps/files/strip` | PLANTED traversal (`file`): `../` is removed once, so `....//` survives; an absolute name is refused |
//! | `GET /app/gaps/files/semi` | PLANTED traversal (`file`): a literal `../` is refused, `;` parameters are dropped after that check, so `..;/` climbs |
//! | `GET /app/gaps/files/ext` | PLANTED traversal (`file`): `.md` is appended, a NUL ends the name first |
//! | `GET /app/gaps/files/safe` | Control: only the last segment of `file`, inside the documents |
//! | `GET /app/gaps/error/express` | PLANTED trace: an Express style `500` page, frames after `&nbsp; &nbsp;at` |
//! | `GET /app/gaps/error/plain` | Control: a `500` page with no frames |
//! | `GET /app/gaps/error/docs` | Control: a `200` page that names one frame and a path in prose |
//! | `GET /app/gaps/listing/serve-index` | PLANTED listing: Node `serve-index` (`listing directory /ftp`) |
//! | `GET /app/gaps/listing/iis` | PLANTED listing: IIS (`host - /ftp/`) |
//! | `GET /app/gaps/listing/ordinary` | Control: a page titled `Acme - /pricing` |
//! | `GET /app/gaps/listing/prose` | Control: a page that only mentions `listing directory /x` |

use std::io;

use super::active::sim;
use super::auth::{Form, Out};
use super::router::{AppRoute, Call};
use crate::server::{Conn, Next, Request, Stream};

/// The one URL the redirect fixtures allow.
pub const ALLOWED: &str = "https://allowed.test/app";

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/gaps/redirect/contains",
        "redirect_contains",
        "PLANTED allow-list bypass: any value containing the allowed URL",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/redirect/strict",
        "redirect_strict",
        "control: only the allowed URL itself",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/files/deep",
        "files_deep",
        "PLANTED traversal, base five levels deep",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/files/strip",
        "files_strip",
        "PLANTED traversal, ../ removed once",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/files/semi",
        "files_semi",
        "PLANTED traversal, ../ refused but ..;/ not",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/files/ext",
        "files_ext",
        "PLANTED traversal, extension appended, NUL ends the name",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/files/safe",
        "files_safe",
        "control: last segment only",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/error/express",
        "error_express",
        "PLANTED Express HTML stack trace",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/error/plain",
        "error_plain",
        "control: 500 with no frames",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/error/docs",
        "error_docs",
        "control: prose naming one frame",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/listing/serve-index",
        "listing_serve_index",
        "PLANTED serve-index listing",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/listing/iis",
        "listing_iis",
        "PLANTED IIS listing",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/listing/ordinary",
        "listing_ordinary",
        "control: a page titled like an IIS listing",
    ),
    AppRoute::new(
        "GET",
        "/app/gaps/listing/prose",
        "listing_prose",
        "control: prose about listings",
    ),
];

/// The most a value is read from a query, in bytes.
const MAX_VALUE: usize = 1024;

fn param(req: &Request, name: &str) -> String {
    Form::parse(req.query.as_bytes())
        .get(name)
        .unwrap_or("")
        .chars()
        .take(MAX_VALUE)
        .collect()
}

fn text(status: u16, body: &str) -> Out {
    Out::text(status, "text/plain; charset=utf-8", body)
}

// ---------------------------------------------------------------------------
// Redirects
// ---------------------------------------------------------------------------

fn redirect(to: &str, accept: impl Fn(&str) -> bool) -> Out {
    if to.chars().any(char::is_control) || !accept(to) {
        return text(406, "Unrecognized target URL for redirect\n");
    }
    Out::redirect(302, to)
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

const README: &str = "Welcome to the gaps documents.\n";

/// The file at `path` (from the root): the simulated tree, plus a readme
/// directly under `base`.
fn read(base: &[&str], path: &str) -> Option<&'static str> {
    if path == format!("{}/readme.md", base.join("/")) {
        return Some(README);
    }
    sim::file_at(path)
}

/// `name` below `base`: `/` and `\` separate, `.` and empty segments vanish,
/// `..` goes up one level and stops at the root.
fn resolve(base: &[&str], name: &str) -> String {
    let name = name.replace('\\', "/");
    let mut parts: Vec<&str> = base.to_vec();
    for seg in name.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn rooted(name: &str) -> bool {
    let b = name.as_bytes();
    name.starts_with(['/', '\\']) || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

fn served(base: &[&str], name: &str) -> Out {
    read(base, &resolve(base, name))
        .map_or_else(|| text(404, "no such file\n"), |content| text(200, content))
}

const REFUSED: &str = "absolute paths are not allowed\n";

fn files_deep(file: &str) -> Out {
    if rooted(file) {
        return text(403, REFUSED);
    }
    served(&["srv", "a", "b", "c", "docs"], file)
}

fn files_strip(file: &str) -> Out {
    if rooted(file) {
        return text(403, REFUSED);
    }
    served(&["srv", "www", "docs"], &file.replace("../", ""))
}

fn files_semi(file: &str) -> Out {
    if rooted(file) {
        return text(403, REFUSED);
    }
    if file.contains("../") || file.contains("..\\") {
        return text(400, "parent segments are not allowed\n");
    }
    // Path parameters are dropped by the framework, after the check above.
    let cleaned: Vec<&str> = file
        .split('/')
        .map(|seg| seg.split(';').next().unwrap_or(""))
        .collect();
    served(&["srv", "www", "docs"], &cleaned.join("/"))
}

fn files_ext(file: &str) -> Out {
    if rooted(file) {
        return text(403, REFUSED);
    }
    let base = ["srv", "www", "docs"];
    // An old runtime ends the name at a NUL, so the extension is never added.
    let name = match file.split_once('\0') {
        Some((before, _)) => before.to_owned(),
        None => format!("{file}.md"),
    };
    served(&base, &name)
}

fn files_safe(file: &str) -> Out {
    let last = file.replace('\\', "/");
    let last = last.rsplit('/').next().unwrap_or("").to_owned();
    served(&["srv", "www", "docs"], &last)
}

// ---------------------------------------------------------------------------
// Error pages and listings
// ---------------------------------------------------------------------------

const EXPRESS_ERROR: &str = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<div id=\"wrapper\">\n<h1>Gaps Express</h1>\n<h2><em>500</em> Error: Unexpected path in HTTP request</h2>\n<ul id=\"stacktrace\"><li> &nbsp; &nbsp;at /gaps-app/build/routes/redirect.js:18:18</li>\n<li> &nbsp; &nbsp;at Layer.handle [as handle_request] (/gaps-app/node_modules/express/lib/router/layer.js:95:5)</li>\n<li> &nbsp; &nbsp;at next (/gaps-app/node_modules/express/lib/router/route.js:149:13)</li>\n</ul>\n</div>\n</body>\n</html>\n";

const PLAIN_ERROR: &str = "<!DOCTYPE html><html><head><title>Error</title></head><body><h1>Internal Server Error</h1><p>Something went wrong. Reference 7f3a.</p></body></html>\n";

const DOCS_PAGE: &str = "<!DOCTYPE html><html><head><title>Reading errors</title></head><body><h1>Reading errors</h1><p>A log line can end with&nbsp;at /srv/app/a.js:1:2 and a paragraph may name /srv/app/b.js without a position.</p></body></html>\n";

const SERVE_INDEX: &str = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no\">\n<title>listing directory /ftp</title>\n</head>\n<body class=\"directory\">\n<div id=\"wrapper\">\n<h1><a href=\"/\">~</a>/<a href=\"/ftp\">ftp</a></h1>\n<ul id=\"files\" class=\"view-tiles\">\n<li><a href=\"/ftp/quarantine\" class=\"icon icon-directory\" title=\"quarantine\"><span class=\"name\">quarantine</span></a></li>\n<li><a href=\"/ftp/legal.md\" class=\"icon icon-md\" title=\"legal.md\"><span class=\"name\">legal.md</span></a></li>\n</ul>\n</div>\n</body>\n</html>\n";

const IIS_LISTING: &str = "<html><head><title>testbed - /ftp/</title></head><body><H1>testbed - /ftp/</H1><hr>\r\n\r\n<pre><A HREF=\"/\">[To Parent Directory]</A><br><br>12/1/2026  9:00 PM        &lt;dir&gt; <A HREF=\"/ftp/quarantine/\">quarantine</A><br>12/1/2026  9:00 PM         1234 <A HREF=\"/ftp/legal.md\">legal.md</A><br></pre><hr></body></html>\r\n";

const ORDINARY_PAGE: &str = "<html><head><title>Acme - /pricing</title></head><body><h1>Acme - /pricing</h1><p>Plans start at five dollars.</p></body></html>\n";

const PROSE_PAGE: &str = "<html><head><title>Serving files</title></head><body><h1>Serving files</h1><p>Run it and open listing directory /x to see the files. The server may show an Index of /x page.</p></body></html>\n";

/// The answer of route `id` to `req`.
#[must_use]
pub fn handle(id: &str, req: &Request) -> Out {
    let to = || param(req, "to");
    let file = || param(req, "file");
    match id {
        "redirect_contains" => redirect(&to(), |v| v.contains(ALLOWED)),
        "redirect_strict" => redirect(&to(), |v| v == ALLOWED),
        "files_deep" => files_deep(&file()),
        "files_strip" => files_strip(&file()),
        "files_semi" => files_semi(&file()),
        "files_ext" => files_ext(&file()),
        "files_safe" => files_safe(&file()),
        "error_express" => Out::html(500, EXPRESS_ERROR),
        "error_plain" => Out::html(500, PLAIN_ERROR),
        "error_docs" => Out::html(200, DOCS_PAGE),
        "listing_serve_index" => Out::html(200, SERVE_INDEX),
        "listing_iis" => Out::html(200, IIS_LISTING),
        "listing_ordinary" => Out::html(200, ORDINARY_PAGE),
        "listing_prose" => Out::html(200, PROSE_PAGE),
        _ => text(500, "unrouted\n"),
    }
}

/// Serve a route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let out = handle(call.id, req);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::{documented_rows, groups};
    use super::*;

    fn get(id: &str, query: &str) -> Out {
        let raw = format!("GET /app/gaps/x?{query} HTTP/1.1\r\nHost: h\r\n\r\n");
        let req = Request::parse(raw.as_bytes())
            .expect("parse")
            .expect("whole")
            .0;
        handle(id, &req)
    }

    fn body(out: &Out) -> String {
        String::from_utf8_lossy(&out.body).into_owned()
    }

    fn location(out: &Out) -> Option<String> {
        out.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
    }

    fn up(n: usize) -> String {
        "..%2F".repeat(n)
    }

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("gaps.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        let all: Vec<_> = groups().into_iter().flatten().collect();
        for r in ROUTES {
            assert!(all.contains(&r), "{}", r.pattern);
            assert!(!r.test_only());
        }
    }

    #[test]
    fn the_contains_redirect_accepts_the_url_anywhere_and_the_strict_one_only_itself() {
        let kept = format!("to=https://example.invalid/?x={ALLOWED}");
        let out = get("redirect_contains", &kept);
        assert_eq!(out.status, 302);
        assert_eq!(
            location(&out).as_deref(),
            Some(&format!("https://example.invalid/?x={ALLOWED}")[..])
        );
        assert_eq!(
            get("redirect_contains", "to=https://example.invalid/").status,
            406
        );
        assert_eq!(get("redirect_strict", &kept).status, 406);
        assert_eq!(get("redirect_strict", &format!("to={ALLOWED}")).status, 302);
    }

    #[test]
    fn each_traversal_route_gives_up_the_passwd_only_to_its_own_form() {
        let passwd = |out: &Out| out.status == 200 && body(out).starts_with("root:");
        // deep: five levels needed.
        assert!(!passwd(&get(
            "files_deep",
            &format!("file={}etc/passwd", up(2))
        )));
        assert!(passwd(&get(
            "files_deep",
            &format!("file={}etc/passwd", up(8))
        )));
        assert!(!passwd(&get("files_deep", "file=/etc/passwd")));
        assert_eq!(get("files_deep", "file=readme.md").status, 200);
        // strip: only the nested form survives the single removal.
        assert!(!passwd(&get(
            "files_strip",
            &format!("file={}etc/passwd", up(8))
        )));
        let nested = "....//".repeat(8);
        assert!(passwd(&get(
            "files_strip",
            &format!("file={nested}etc/passwd")
        )));
        // semi: a literal ../ is refused, ..;/ is not.
        assert_eq!(
            get("files_semi", &format!("file={}etc/passwd", up(8))).status,
            400
        );
        let semi = "..;/".repeat(8);
        assert!(passwd(&get(
            "files_semi",
            &format!("file={semi}etc/passwd")
        )));
        // ext: only the NUL form.
        assert!(!passwd(&get(
            "files_ext",
            &format!("file={}etc/passwd", up(8))
        )));
        assert!(passwd(&get(
            "files_ext",
            &format!("file={}etc/passwd%00", up(8))
        )));
        // The control reads nothing outside the documents.
        assert!(!passwd(&get(
            "files_safe",
            &format!("file={}etc/passwd", up(8))
        )));
        assert!(!passwd(&get("files_safe", "file=/etc/passwd")));
        assert_eq!(get("files_safe", "file=readme.md").status, 200);
    }

    #[test]
    fn the_pages_have_the_shapes_the_checks_read() {
        let express = get("error_express", "");
        assert_eq!(express.status, 500);
        assert!(
            body(&express).contains("&nbsp; &nbsp;at /gaps-app/build/routes/redirect.js:18:18")
        );
        assert!(!body(&get("error_plain", "")).contains("&nbsp;"));
        assert!(
            body(&get("listing_serve_index", "")).contains("<title>listing directory /ftp</title>")
        );
        assert!(body(&get("listing_iis", "")).contains("<title>testbed - /ftp/</title>"));
    }
}
