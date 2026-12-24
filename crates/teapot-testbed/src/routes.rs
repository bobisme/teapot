//! The documented path table, and the dispatcher that maps a path to an endpoint.
//!
//! A request whose `Host` is `other.testbed.test` is served by the same table, except that `/hello` answers with a different body (a stand-in for an out-of-scope host).
//!
//! Every path in this table is exact (no prefix matching); parameters go in the
//! query string. The one exception is the `/app/` group (part 2), which has path
//! parameters and is routed by `endpoints::app::router`, not listed here.
//! Unknown paths get a plain `404`. The same table is served at `/` and printed by
//! `teapot-testbed --help`; a unit test checks that the rows below list exactly
//! the paths in [`ROUTES`], in order. Both the plain and the TLS listener serve
//! every path; over TLS the same endpoint code runs on the decrypted stream.
//!
//! | Path | Behaviour | Parameters (default) |
//! |---|---|---|
//! | `/` | This table, as text | none |
//! | `/hello` | `200`, short text body, `Content-Length` | none |
//! | `/echo` | What the origin received: method, target, headers in order, body length and SHA-256 | none |
//! | `/echo/json` | What the origin received as JSON: method, target, version, headers in order, body, body length and SHA-256 | none |
//! | `/echo/raw` | The request head byte for byte, then the body | none |
//! | `/v1/orders` | `POST` a JSON order: `200` summary, `500` with a stack-trace-like body when any `items[].qty` is negative, `400` for a body that is not an order | none |
//! | `/status` | An empty response with the given status | `code` (200) |
//! | `/expect` | `Expect: 100-continue` handling, then reports the body length | `mode` = `continue` (send `100`), `silent` (no `100`), `reject` (`417`, body unread, close) |
//! | `/chunked` | Chunked body, one write per chunk | `chunks` (3), `size` (16), `delay_ms` (0) |
//! | `/chunked/odd` | Legal but odd chunking: leading zeros, upper-case hex, extensions, `000` last chunk, trailers | none |
//! | `/chunked/trailers` | Chunked body followed by trailer fields | none |
//! | `/large` | Generated body, never stored | `bytes` (1048576), `framing` = `length` or `chunked` |
//! | `/endless` | Chunked body that never ends | `block` (65536), `delay_ms` (0) |
//! | `/slow` | A valid response written a few bytes at a time | `chunk` (1), `delay_ms` (10) |
//! | `/stall` | Reads the request, then sends nothing (`head`) or a partial body (`body`) | `phase` = `head` or `body`, `ms` (0 = until the peer closes) |
//! | `/sse` | `text/event-stream`, stays open, one event per interval | `count` (0 = unlimited), `interval_ms` (1000), `framing` = `chunked` or `close` |
//! | `/ws` | `WebSocket` echo (text, binary, fragments, ping, close) | none |
//! | `/bomb` | Compressed body that expands to `mib` MiB of zeros | `mib` (64, at most 1024), `enc` = `gzip` or `deflate` |
//! | `/malformed/dup-cl` | Two different `Content-Length` values | none |
//! | `/malformed/cl-te` | `Content-Length` and `Transfer-Encoding: chunked` together | none |
//! | `/malformed/short-body` | `Content-Length: 100`, fewer bytes sent, then close | `sent` (40) |
//! | `/malformed/short-chunked` | A 16-byte chunk cut off after 4 bytes, then close | none |
//! | `/malformed/head-cl` | `HEAD`: `Content-Length: 1234` and no body; `GET`: the 1234 bytes | none |
//! | `/malformed/bad-chunk` | Chunked response with a non-hex chunk size | none |
//! | `/malformed/chunk-overflow` | Chunked response with a chunk size over 64 bits | none |
//! | `/malformed/no-last-chunk` | Chunked response that closes without the final chunk | none |
//! | `/malformed/bare-lf` | Status line and fields ending in a bare LF | none |
//! | `/malformed/obs-fold` | A field value folded over three lines | none |
//! | `/malformed/no-framing` | `200` with neither length nor chunking, body ends at close | none |
//! | `/interop/page` | A page for a real browser: reports how it was fetched, fetches `/hello`; with `decoy`, points at that origin every way a page can | `decoy` (none) |
//! | `/interop/ws` | A page that opens a `WebSocket` to `/ws` and reports the echo | none |
//! | `/interop/large` | A page that streams `/large` and counts it, then downloads it through a `download` link | `bytes` (8388608), `settle_ms` (2000) |
//! | `/interop/sw` | A page that registers a service worker, which fetches `/hello` while it installs | none |
//! | `/interop/sw.js` | That service worker | none |
//! | `/interop/altsvc` | A page with `Alt-Svc: h3` on the given UDP port that fetches `/hello` three times and reports each protocol | `port` |
//! | `/interop/webrtc` | A page that gathers WebRTC candidates with the given STUN server | `stun` (host:port), `wait_ms` (5000) |
//! | `/interop/poll` | A page that fetches `/hello` again and again and never finishes | `interval_ms` (250) |
//! | `/interop/idle` | A page that does nothing and holds its load event for the given time: a browser left idle | `ms` (60000, at most 300000) |
//! | `/interop/hold` | Answers after a delay; the interop pages hold their load event with it | `ms` (15000, at most 30000) |
//! | `/robots.txt` | `Disallow: /app/admin` and the sitemap's address (bn-3gfk, the `/app/` part) | none |
//! | `/sitemap.xml` | The `/app/` public pages (`home`, `about`, `login`) as a sitemap (bn-3gfk) | none |

use std::fmt::Write as _;
use std::io;

use crate::endpoints::app;
use crate::endpoints::{bomb, chunked, interop, malformed, orders, plain, slow, sse, websocket};
use crate::server::{Conn, Next, Request, Stream};

/// Which endpoint a path belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// [`plain::index`]
    Index,
    /// [`plain::hello`]
    Hello,
    /// [`plain::echo`]
    Echo,
    /// [`orders::echo_json_endpoint`]
    EchoJson,
    /// [`plain::echo_raw`]
    EchoRaw,
    /// [`orders::orders`]
    Orders,
    /// [`plain::status`]
    Status,
    /// [`plain::expect`]
    Expect,
    /// [`chunked::chunked`]
    Chunked,
    /// [`chunked::odd`]
    OddChunked,
    /// [`chunked::trailers`]
    Trailers,
    /// [`chunked::large`]
    Large,
    /// [`chunked::endless`]
    Endless,
    /// [`slow::slow`]
    Slow,
    /// [`slow::stall`]
    Stall,
    /// [`sse::events`]
    Sse,
    /// [`websocket::echo`]
    WebSocket,
    /// [`bomb::bomb`]
    Bomb,
    /// [`malformed::dup_content_length`]
    DupContentLength,
    /// [`malformed::content_length_and_te`]
    ContentLengthAndTe,
    /// [`malformed::short_body`]
    ShortBody,
    /// [`malformed::short_chunked`]
    ShortChunked,
    /// [`malformed::head_content_length`]
    HeadContentLength,
    /// [`malformed::bad_chunk`]
    BadChunk,
    /// [`malformed::chunk_overflow`]
    ChunkOverflow,
    /// [`malformed::no_last_chunk`]
    NoLastChunk,
    /// [`malformed::bare_lf`]
    BareLf,
    /// [`malformed::obs_fold`]
    ObsFold,
    /// [`malformed::no_framing`]
    NoFraming,
    /// [`interop::serve`]: the pages a real browser loads (bn-3mn).
    Interop,
    /// [`app::auth::serve_public`]: `/robots.txt` and `/sitemap.xml` (bn-3gfk).
    AppPublic,
}

/// One row of the path table.
#[derive(Clone, Copy, Debug)]
pub struct Route {
    /// Exact path.
    pub path: &'static str,
    /// Endpoint.
    pub kind: Kind,
    /// What it does.
    pub doc: &'static str,
    /// Query parameters and their defaults.
    pub params: &'static str,
}

const fn route(path: &'static str, kind: Kind, doc: &'static str, params: &'static str) -> Route {
    Route {
        path,
        kind,
        doc,
        params,
    }
}

/// Every path the testbed serves.
pub const ROUTES: &[Route] = &[
    route("/", Kind::Index, "this table, as text", ""),
    route(
        "/hello",
        Kind::Hello,
        "200, short text body with Content-Length",
        "",
    ),
    route(
        "/echo",
        Kind::Echo,
        "what the origin received: method, target, headers in order, body length and SHA-256",
        "",
    ),
    route(
        "/echo/json",
        Kind::EchoJson,
        "what the origin received as JSON: method, target, version, headers in order, body, length, SHA-256",
        "",
    ),
    route(
        "/echo/raw",
        Kind::EchoRaw,
        "the request head byte for byte, then the body",
        "",
    ),
    route(
        "/v1/orders",
        Kind::Orders,
        "POST a JSON order: 200 summary; 500 with a stack-trace-like body for a negative items[].qty; 400 for a non-order",
        "",
    ),
    route(
        "/status",
        Kind::Status,
        "an empty response with the given status",
        "code=200",
    ),
    route(
        "/expect",
        Kind::Expect,
        "Expect: 100-continue handling, then reports the body length",
        "mode=continue|silent|reject",
    ),
    route(
        "/chunked",
        Kind::Chunked,
        "chunked body, one write per chunk",
        "chunks=3 size=16 delay_ms=0",
    ),
    route(
        "/chunked/odd",
        Kind::OddChunked,
        "legal but odd chunking: leading zeros, upper-case hex, extensions, trailers",
        "",
    ),
    route(
        "/chunked/trailers",
        Kind::Trailers,
        "chunked body followed by trailer fields",
        "",
    ),
    route(
        "/large",
        Kind::Large,
        "generated body, never stored",
        "bytes=1048576 framing=length|chunked",
    ),
    route(
        "/endless",
        Kind::Endless,
        "chunked body that never ends",
        "block=65536 delay_ms=0",
    ),
    route(
        "/slow",
        Kind::Slow,
        "a valid response written a few bytes at a time",
        "chunk=1 delay_ms=10",
    ),
    route(
        "/stall",
        Kind::Stall,
        "reads the request, then sends nothing (head) or a partial body (body)",
        "phase=head|body ms=0 first=0",
    ),
    route(
        "/sse",
        Kind::Sse,
        "text/event-stream that stays open, one event per interval",
        "count=0 interval_ms=1000 framing=chunked|close",
    ),
    route(
        "/ws",
        Kind::WebSocket,
        "WebSocket echo (text, binary, fragments, ping, close)",
        "",
    ),
    route(
        "/bomb",
        Kind::Bomb,
        "compressed body that expands to `mib` MiB of zeros",
        "mib=64 (max 1024) enc=gzip|deflate",
    ),
    route(
        "/malformed/dup-cl",
        Kind::DupContentLength,
        "two different Content-Length values",
        "",
    ),
    route(
        "/malformed/cl-te",
        Kind::ContentLengthAndTe,
        "Content-Length and Transfer-Encoding: chunked together",
        "",
    ),
    route(
        "/malformed/short-body",
        Kind::ShortBody,
        "Content-Length: 100, fewer bytes sent, then close",
        "sent=40",
    ),
    route(
        "/malformed/short-chunked",
        Kind::ShortChunked,
        "a 16-byte chunk cut off after 4 bytes, then close",
        "",
    ),
    route(
        "/malformed/head-cl",
        Kind::HeadContentLength,
        "HEAD: Content-Length 1234 and no body; GET: the 1234 bytes",
        "",
    ),
    route(
        "/malformed/bad-chunk",
        Kind::BadChunk,
        "chunked response with a non-hex chunk size",
        "",
    ),
    route(
        "/malformed/chunk-overflow",
        Kind::ChunkOverflow,
        "chunked response with a chunk size over 64 bits",
        "",
    ),
    route(
        "/malformed/no-last-chunk",
        Kind::NoLastChunk,
        "chunked response that closes without the final chunk",
        "",
    ),
    route(
        "/malformed/bare-lf",
        Kind::BareLf,
        "status line and fields ending in a bare LF",
        "",
    ),
    route(
        "/malformed/obs-fold",
        Kind::ObsFold,
        "a field value folded over three lines",
        "",
    ),
    route(
        "/malformed/no-framing",
        Kind::NoFraming,
        "200 with neither length nor chunking; the body ends at close",
        "",
    ),
    route(
        "/interop/page",
        Kind::Interop,
        "a page for a real browser: how it was fetched, plus a fetch of /hello; decoy points at another origin every way a page can",
        "decoy=host:port",
    ),
    route(
        "/interop/ws",
        Kind::Interop,
        "a page that opens a WebSocket to /ws and reports the echo",
        "",
    ),
    route(
        "/interop/large",
        Kind::Interop,
        "a page that streams /large and counts it, then downloads it",
        "bytes=8388608 settle_ms=2000",
    ),
    route(
        "/interop/sw",
        Kind::Interop,
        "a page that registers a service worker, which fetches /hello while it installs",
        "",
    ),
    route("/interop/sw.js", Kind::Interop, "that service worker", ""),
    route(
        "/interop/altsvc",
        Kind::Interop,
        "a page with Alt-Svc h3 on a UDP port that fetches /hello three times",
        "port",
    ),
    route(
        "/interop/webrtc",
        Kind::Interop,
        "a page that gathers WebRTC candidates with the given STUN server",
        "stun=host:port wait_ms=5000",
    ),
    route(
        "/interop/poll",
        Kind::Interop,
        "a page that fetches /hello again and again and never finishes",
        "interval_ms=250",
    ),
    route(
        "/interop/idle",
        Kind::Interop,
        "a page that does nothing and holds its load event for the given time: a browser left idle",
        "ms=60000 (max 300000)",
    ),
    route(
        "/interop/hold",
        Kind::Interop,
        "answers after a delay; the interop pages hold their load event with it",
        "ms=15000 (max 30000)",
    ),
    route(
        "/robots.txt",
        Kind::AppPublic,
        "Disallow /app/admin and the sitemap's address",
        "",
    ),
    route(
        "/sitemap.xml",
        Kind::AppPublic,
        "the /app/ public pages as a sitemap",
        "",
    ),
    // M6 (notes/m6-layout.md): standalone route rows when required.
    // bn-1h64: Loopback challenge fixtures.
    // bn-3pxi: Demo landing and tour targets.
];

/// Look up the endpoint for an exact path.
#[must_use]
pub fn find(path: &str) -> Option<&'static Route> {
    ROUTES.iter().find(|r| r.path == path)
}

/// The path table as plain text, for `/` and `--help`.
#[must_use]
pub fn table_text() -> String {
    let width = ROUTES.iter().map(|r| r.path.len()).max().unwrap_or(0);
    let mut out = String::new();
    for r in ROUTES {
        let _ = write!(out, "  {:width$}  {}", r.path, r.doc);
        if !r.params.is_empty() {
            let _ = write!(out, " [{}]", r.params);
        }
        out.push('\n');
    }
    out
}

/// Run the endpoint for `req`, or answer `404`.
///
/// # Errors
/// Fails when the transport fails; the caller then drops the connection.
pub async fn dispatch<S>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next>
where
    S: Stream,
{
    // M6 (notes/m6-layout.md): standalone dispatch only if required; prefer the app router.
    // bn-1h64: Loopback challenge fixtures.
    // bn-3pxi: Demo landing and tour targets.
    // bn-11nm (M4, notes/m4-layout.md): `/app/...` goes to the routed group
    // (`endpoints::app::router`) before the exact table.
    if req.path == "/app" || req.path.starts_with("/app/") {
        return app::router::dispatch(conn, req).await;
    }
    let Some(route) = find(&req.path) else {
        return conn
            .respond(req, 404, &[("Content-Type", "text/plain")], b"not found\n")
            .await;
    };
    if route.kind == Kind::Hello && orders::is_other_host(req) {
        return orders::other_host(conn, req).await;
    }
    match route.kind {
        Kind::Index => plain::index(conn, req).await,
        Kind::Hello => plain::hello(conn, req).await,
        Kind::Echo => plain::echo(conn, req).await,
        Kind::EchoJson => orders::echo_json_endpoint(conn, req).await,
        Kind::EchoRaw => plain::echo_raw(conn, req).await,
        Kind::Orders => orders::orders(conn, req).await,
        Kind::Status => plain::status(conn, req).await,
        Kind::Expect => plain::expect(conn, req).await,
        Kind::Chunked => chunked::chunked(conn, req).await,
        Kind::OddChunked => chunked::odd(conn, req).await,
        Kind::Trailers => chunked::trailers(conn, req).await,
        Kind::Large => chunked::large(conn, req).await,
        Kind::Endless => chunked::endless(conn, req).await,
        Kind::Slow => slow::slow(conn, req).await,
        Kind::Stall => slow::stall(conn, req).await,
        Kind::Sse => sse::events(conn, req).await,
        Kind::WebSocket => websocket::echo(conn, req).await,
        Kind::Bomb => bomb::bomb(conn, req).await,
        Kind::DupContentLength => malformed::dup_content_length(conn, req).await,
        Kind::ContentLengthAndTe => malformed::content_length_and_te(conn, req).await,
        Kind::ShortBody => malformed::short_body(conn, req).await,
        Kind::ShortChunked => malformed::short_chunked(conn, req).await,
        Kind::HeadContentLength => malformed::head_content_length(conn, req).await,
        Kind::BadChunk => malformed::bad_chunk(conn, req).await,
        Kind::ChunkOverflow => malformed::chunk_overflow(conn, req).await,
        Kind::NoLastChunk => malformed::no_last_chunk(conn, req).await,
        Kind::BareLf => malformed::bare_lf(conn, req).await,
        Kind::ObsFold => malformed::obs_fold(conn, req).await,
        Kind::NoFraming => malformed::no_framing(conn, req).await,
        Kind::Interop => interop::serve(conn, req).await,
        Kind::AppPublic => app::auth::serve_public(conn, req).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table in this file's docs lists exactly the paths in [`ROUTES`].
    #[test]
    fn doc_table_matches_routes() {
        let source = include_str!("routes.rs");
        let documented: Vec<&str> = source
            .lines()
            .filter_map(|l| l.strip_prefix("//! | `"))
            .filter_map(|l| l.split_once('`').map(|(p, _)| p))
            .collect();
        let actual: Vec<&str> = ROUTES.iter().map(|r| r.path).collect();
        assert_eq!(documented, actual);
    }

    #[test]
    fn paths_are_unique_and_absolute() {
        for (i, r) in ROUTES.iter().enumerate() {
            assert!(r.path.starts_with('/'));
            assert!(
                ROUTES[i + 1..].iter().all(|o| o.path != r.path),
                "{}",
                r.path
            );
        }
    }
}
