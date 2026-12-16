//! Every testbed endpoint, over real loopback sockets and under the lab runtime
//! over virtual TCP (bn-9tg).
//!
//! One catalogue of cases ([`catalogue`]) names a request, how to read the
//! answer and what the answer must be; most checks are exact bytes, because the
//! bytes are the point. The loopback tests send each case with a plain blocking
//! socket (and a few over TLS); the lab tests send the same catalogue through the
//! same endpoint code over `VirtualTcpStream`s, under `teapot-lab`'s driver, and
//! check with `SeedLoop` that each seed gives the same trace twice.

use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::tcp::{VirtualTcpListener, VirtualTcpStream};
use asupersync::tls::{Certificate, TlsConnector};
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::seed_loop::SeedLoop;
use teapot_test_support::sock::{Bounded, bounded_within};
use teapot_testbed::endpoints::{chunked, malformed, orders, plain, slow, websocket};
use teapot_testbed::routes::ROUTES;
use teapot_testbed::server::{self, ConnRecord, Options, Recorder, StartError, Testbed};
use teapot_testbed::tls::{self, KeyAlg};

// ---------------------------------------------------------------------------
// The catalogue
// ---------------------------------------------------------------------------

/// How the client reads the answer.
#[derive(Clone, Copy, Debug)]
enum ReadMode {
    /// Until the server closes.
    ToEof,
    /// At least this many bytes, then the client closes.
    AtLeast(usize),
    /// Whatever arrives within this long (virtual time in the lab), then the
    /// client closes.
    Quiet(Duration),
}

/// What the answer must be.
#[derive(Clone)]
enum Check {
    Exact(Vec<u8>),
    With(fn(&[u8]) -> Result<(), String>),
}

#[derive(Clone)]
struct Case {
    /// The route this case covers.
    path: &'static str,
    request: Vec<u8>,
    read: ReadMode,
    check: Check,
}

impl Case {
    fn verify(&self, got: &[u8]) {
        match &self.check {
            Check::Exact(want) => assert!(
                got == want.as_slice(),
                "{}: got\n{}\nwant\n{}",
                self.path,
                String::from_utf8_lossy(got).escape_debug(),
                String::from_utf8_lossy(want).escape_debug()
            ),
            Check::With(f) => {
                if let Err(e) = f(got) {
                    panic!(
                        "{}: {e}\ngot {}",
                        self.path,
                        String::from_utf8_lossy(got).escape_debug()
                    );
                }
            }
        }
    }
}

fn get(target: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\n\r\n").into_bytes()
}

fn get_keep(target: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: testbed\r\n\r\n").into_bytes()
}

fn post_json(target: &str, host: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The answer has this status and its body contains `needle`.
fn check_orders(got: &[u8], status: u16, needle: &str) -> Result<(), String> {
    let (head, body) = split_head(got)?;
    if !head.starts_with(&format!("HTTP/1.1 {status} ")) {
        return Err(format!("status is not {status}"));
    }
    String::from_utf8_lossy(body)
        .contains(needle)
        .then_some(())
        .ok_or_else(|| format!("body lacks {needle:?}"))
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

const fn exact(path: &'static str, request: Vec<u8>, want: Vec<u8>) -> Case {
    Case {
        path,
        request,
        read: ReadMode::ToEof,
        check: Check::Exact(want),
    }
}

fn with(
    path: &'static str,
    request: Vec<u8>,
    read: ReadMode,
    f: fn(&[u8]) -> Result<(), String>,
) -> Case {
    Case {
        path,
        request,
        read,
        check: Check::With(f),
    }
}

/// Split a response into head and body at the first empty line.
fn split_head(bytes: &[u8]) -> Result<(&str, &[u8]), String> {
    let at = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no end of head")?;
    let head = std::str::from_utf8(&bytes[..at]).map_err(|e| e.to_string())?;
    Ok((head, &bytes[at + 4..]))
}

/// Decode a strict chunked body; returns the data and the trailer section.
fn dechunk(mut body: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut out = Vec::new();
    loop {
        let eol = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("no chunk size line")?;
        let line = std::str::from_utf8(&body[..eol]).map_err(|e| e.to_string())?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|e| e.to_string())?;
        body = &body[eol + 2..];
        if size == 0 {
            return Ok((out, body.to_vec()));
        }
        if body.len() < size + 2 || &body[size..size + 2] != b"\r\n" {
            return Err(format!("chunk of {size} not followed by CRLF"));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

fn pattern(len: usize) -> Vec<u8> {
    chunked::pattern_block(0, len)
}

fn masked(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let key = [0x11u8, 0x22, 0x33, 0x44];
    let mut out = websocket::encode_frame(fin, opcode, payload);
    let at = out.len() - payload.len();
    out.truncate(at);
    out[1] |= 0x80;
    out.extend_from_slice(&key);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    out
}

const OCTETS: &str = "Content-Type: application/octet-stream\r\n";

/// Every route with at least one case. `with_bomb` adds `/bomb` (it costs CPU).
#[allow(clippy::too_many_lines, reason = "one flat list of cases reads best")]
fn catalogue() -> Vec<Case> {
    let echo_request: &[u8] =
        b"POST /echo?q=1&r HTTP/1.1\r\nhost: testbed\r\nX-Zed: last\r\nx-alpha: A  B\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
    let echo_raw_request: &[u8] =
        b"PUT /echo/raw HTTP/1.1\r\nHost: testbed\r\nX-Odd-Case: yes\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n";
    let echo_body = cat(&[
        b"method: POST\ntarget: /echo?q=1&r\nversion: HTTP/1.1\nheader: host: testbed\nheader: X-Zed: last\n",
        b"header: x-alpha: A  B\nheader: Content-Length: 3\nheader: Connection: close\nbody-length: 3\n",
        format!("body-sha256: {}\n", plain::sha256_hex(b"abc")).as_bytes(),
    ]);
    let head_len = echo_raw_request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("head")
        + 4;
    let raw_echoed = cat(&[&echo_raw_request[..head_len], b"abcde"]);
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    vec![
        with("/", get("/"), ReadMode::ToEof, |got| {
            let (_, body) = split_head(got)?;
            let text = std::str::from_utf8(body).map_err(|e| e.to_string())?;
            ROUTES
                .iter()
                .all(|r| text.contains(r.path))
                .then_some(())
                .ok_or_else(|| "a path is missing".to_owned())
        }),
        exact(
            "/hello",
            get("/hello"),
            cat(&[
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\n",
                plain::HELLO,
            ]),
        ),
        exact(
            "/echo",
            echo_request.to_vec(),
            cat(&[
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    echo_body.len()
                )
                .as_bytes(),
                &echo_body,
            ]),
        ),
        with(
            "/echo/json",
            post_json("/echo/json?a=1", "testbed", r#"{"k":"v"}"#),
            ReadMode::ToEof,
            |got| {
                let (head, body) = split_head(got)?;
                if !head.contains("Content-Type: application/json") {
                    return Err("not JSON".to_owned());
                }
                let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
                let want = serde_json::json!({
                    "method": "POST",
                    "target": "/echo/json?a=1",
                    "version": "HTTP/1.1",
                    "headers": [
                        ["Host", "testbed"],
                        ["Content-Type", "application/json"],
                        ["Content-Length", "9"],
                        ["Connection", "close"],
                    ],
                    "body": r#"{"k":"v"}"#,
                    "body_length": 9,
                    "body_sha256": plain::sha256_hex(br#"{"k":"v"}"#),
                });
                (v == want).then_some(()).ok_or_else(|| format!("got {v}"))
            },
        ),
        with(
            "/v1/orders",
            post_json("/v1/orders", "testbed", r#"{"items":[{"sku":"a","qty":2},{"qty":3}]}"#),
            ReadMode::ToEof,
            |got| check_orders(got, 200, r#"{"items":2,"status":"ok","total_qty":5}"#),
        ),
        with(
            "/v1/orders",
            post_json("/v1/orders", "testbed", r#"{"items":[{"sku":"a","qty":-1}]}"#),
            ReadMode::ToEof,
            |got| check_orders(got, 500, "IllegalStateException: quantity -1 below zero for items[0]"),
        ),
        with(
            "/v1/orders",
            post_json("/v1/orders", "testbed", "nope"),
            ReadMode::ToEof,
            |got| check_orders(got, 400, "body is not JSON"),
        ),
        with(
            "/v1/orders",
            get("/v1/orders"),
            ReadMode::ToEof,
            |got| check_orders(got, 405, "POST only"),
        ),
        exact(
            "/hello",
            format!("GET /hello HTTP/1.1\r\nHost: {}:1234\r\nConnection: close\r\n\r\n", orders::OTHER_HOST).into_bytes(),
            cat(&[
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 26\r\nConnection: close\r\n\r\n",
                orders::OTHER_HELLO,
            ]),
        ),
        exact(
            "/echo/raw",
            echo_raw_request.to_vec(),
            cat(&[
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    raw_echoed.len()
                )
                .as_bytes(),
                &raw_echoed,
            ]),
        ),
        exact(
            "/status",
            get("/status?code=204"),
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec(),
        ),
        exact(
            "/status",
            get("/status?code=503"),
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ),
        exact(
            "/status",
            get("/no/such/path"),
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot found\n"
                .to_vec(),
        ),
        exact(
            "/expect",
            b"POST /expect HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
                .to_vec(),
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nreceived 4 bytes\n"
                .to_vec(),
        ),
        exact(
            "/expect",
            b"POST /expect?mode=silent HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
                .to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nreceived 4 bytes\n"
                .to_vec(),
        ),
        exact(
            "/expect",
            b"POST /expect?mode=reject HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n".to_vec(),
            b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ),
        exact(
            "/chunked",
            get("/chunked?chunks=2&size=3"),
            cat(&[
                b"HTTP/1.1 200 OK\r\n",
                OCTETS.as_bytes(),
                b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
            ]),
        ),
        exact(
            "/chunked/odd",
            get("/chunked/odd"),
            cat(&[
                b"HTTP/1.1 200 OK\r\n",
                OCTETS.as_bytes(),
                b"Transfer-Encoding: chunked\r\nTrailer: X-Trailer-One, X-Trailer-Two\r\nConnection: close\r\n\r\n",
                chunked::ODD_BODY,
            ]),
        ),
        with("/chunked/trailers", get("/chunked/trailers"), ReadMode::ToEof, |got| {
            let (head, body) = split_head(got)?;
            let (data, trailers) = dechunk(body)?;
            (head.contains("Trailer: X-Checksum, X-Done")
                && data == b"hello world"
                && trailers == b"X-Checksum: 5eb63bbbe01eeed0\r\nX-Done: yes\r\n\r\n")
                .then_some(())
                .ok_or_else(|| "wrong trailers response".to_owned())
        }),
        with("/large", get("/large?bytes=100000"), ReadMode::ToEof, |got| {
            let (head, body) = split_head(got)?;
            (head.contains("Content-Length: 100000") && body == pattern(100_000))
                .then_some(())
                .ok_or_else(|| "wrong large body".to_owned())
        }),
        with("/large", get("/large?bytes=100000&framing=chunked"), ReadMode::ToEof, |got| {
            let (_, body) = split_head(got)?;
            (dechunk(body)?.0 == pattern(100_000))
                .then_some(())
                .ok_or_else(|| "wrong chunked large body".to_owned())
        }),
        with("/endless", get("/endless?block=1000"), ReadMode::AtLeast(200_000), |got| {
            let (head, body) = split_head(got)?;
            // A whole number of 1000-byte chunks of the pattern, as far as it got.
            let mut expected = Vec::new();
            let mut i = 0u64;
            while expected.len() < body.len() {
                expected.extend_from_slice(&chunked::encode_chunk(&chunked::pattern_block(i * 1000, 1000)));
                i += 1;
            }
            (head.contains("Transfer-Encoding: chunked") && body.len() >= 190_000 && expected.starts_with(body))
                .then_some(())
                .ok_or_else(|| "wrong endless body".to_owned())
        }),
        with("/slow", get("/slow?chunk=3&delay_ms=2"), ReadMode::ToEof, |got| {
            let (_, body) = split_head(got)?;
            (body == slow::SLOW_BODY)
                .then_some(())
                .ok_or_else(|| "wrong slow body".to_owned())
        }),
        with(
            "/stall",
            get("/stall"),
            ReadMode::Quiet(Duration::from_millis(300)),
            |got| got.is_empty().then_some(()).ok_or_else(|| "bytes arrived".to_owned()),
        ),
        exact("/stall", get("/stall?phase=body&ms=50"), slow::STALL_HEAD.to_vec()),
        exact(
            "/sse",
            get("/sse?count=2&interval_ms=5"),
            cat(&[
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n",
                &chunked::encode_chunk(b"id: 0\nevent: tick\ndata: 0\n\n"),
                &chunked::encode_chunk(b"id: 1\nevent: tick\ndata: 1\n\n"),
                b"0\r\n\r\n",
            ]),
        ),
        exact(
            "/sse",
            get("/sse?count=1&framing=close"),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\nid: 0\nevent: tick\ndata: 0\n\n"
                .to_vec(),
        ),
        with(
            "/sse",
            get_keep("/sse?interval_ms=10"),
            ReadMode::AtLeast(200),
            |got| {
                let text = std::str::from_utf8(got).map_err(|e| e.to_string())?;
                (text.contains("id: 0\nevent: tick") && text.contains("id: 1\nevent: tick"))
                    .then_some(())
                    .ok_or_else(|| "events missing".to_owned())
            },
        ),
        exact(
            "/ws",
            cat(&[
                format!(
                    "GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
                &masked(true, 1, b"hello"),
                &masked(false, 2, b"par"),
                &masked(true, 0, b"ts"),
                &masked(true, 9, b"ping!"),
                &masked(true, 8, &1000u16.to_be_bytes()),
            ]),
            cat(&[
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                &websocket::encode_frame(true, 1, b"hello"),
                &websocket::encode_frame(false, 2, b"par"),
                &websocket::encode_frame(true, 0, b"ts"),
                &websocket::encode_frame(true, 10, b"ping!"),
                &websocket::encode_frame(true, 8, &1000u16.to_be_bytes()),
            ]),
        ),
        exact(
            "/ws",
            get("/ws"),
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 37\r\nConnection: close\r\n\r\nexpected a WebSocket upgrade request\n"
                .to_vec(),
        ),
        with("/bomb", get("/bomb?mib=2"), ReadMode::ToEof, check_bomb),
        exact("/malformed/dup-cl", get_keep("/malformed/dup-cl"), malformed::DUP_CL.to_vec()),
        exact("/malformed/cl-te", get_keep("/malformed/cl-te"), malformed::CL_TE.to_vec()),
        exact(
            "/malformed/short-body",
            get_keep("/malformed/short-body?sent=7"),
            malformed::short_body_bytes(7),
        ),
        exact(
            "/malformed/short-chunked",
            get_keep("/malformed/short-chunked"),
            malformed::SHORT_CHUNKED.to_vec(),
        ),
        // HEAD, then GET on the same connection: the HEAD answer has no body, so
        // the GET answer starts right after its head.
        exact(
            "/malformed/head-cl",
            cat(&[
                b"HEAD /malformed/head-cl HTTP/1.1\r\nHost: t\r\n\r\n",
                &get("/malformed/head-cl"),
            ]),
            cat(&[
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1234\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1234\r\nConnection: close\r\n\r\n",
                &[b'h'; 1234],
            ]),
        ),
        exact("/malformed/bad-chunk", get_keep("/malformed/bad-chunk"), malformed::BAD_CHUNK.to_vec()),
        exact(
            "/malformed/chunk-overflow",
            get_keep("/malformed/chunk-overflow"),
            malformed::CHUNK_OVERFLOW.to_vec(),
        ),
        exact(
            "/malformed/no-last-chunk",
            get_keep("/malformed/no-last-chunk"),
            malformed::NO_LAST_CHUNK.to_vec(),
        ),
        exact("/malformed/bare-lf", get_keep("/malformed/bare-lf"), malformed::BARE_LF.to_vec()),
        exact("/malformed/obs-fold", get_keep("/malformed/obs-fold"), malformed::OBS_FOLD.to_vec()),
        exact(
            "/malformed/no-framing",
            get_keep("/malformed/no-framing"),
            malformed::NO_FRAMING.to_vec(),
        ),
        // bn-3gfk: the two root files of the `/app/` part (its own tests are in auth.rs).
        with(
            "/robots.txt",
            get("/robots.txt"),
            ReadMode::ToEof,
            |got| check_orders(got, 200, "Disallow: /app/admin"),
        ),
        with(
            "/sitemap.xml",
            get("/sitemap.xml"),
            ReadMode::ToEof,
            |got| check_orders(got, 200, "<loc>http://testbed/app/home</loc>"),
        ),
        // The interop pages (bn-3mn): the same bytes `interop::render` makes.
        exact("/interop/page", get("/interop/page"), interop_bytes("/interop/page", "")),
        exact("/interop/ws", get("/interop/ws"), interop_bytes("/interop/ws", "")),
        exact("/interop/large", get("/interop/large?bytes=9"), interop_bytes("/interop/large", "bytes=9")),
        exact("/interop/sw", get("/interop/sw"), interop_bytes("/interop/sw", "")),
        exact("/interop/sw.js", get("/interop/sw.js"), interop_bytes("/interop/sw.js", "")),
        exact("/interop/altsvc", get("/interop/altsvc?port=4433"), interop_bytes("/interop/altsvc", "port=4433")),
        exact(
            "/interop/webrtc",
            get("/interop/webrtc?stun=192.0.2.7:3478"),
            interop_bytes("/interop/webrtc", "stun=192.0.2.7:3478"),
        ),
        exact("/interop/poll", get("/interop/poll"), interop_bytes("/interop/poll", "")),
        exact("/interop/idle", get("/interop/idle?ms=5"), interop_bytes("/interop/idle", "ms=5")),
        exact("/interop/hold", get("/interop/hold?ms=5"), interop_bytes("/interop/hold", "ms=5")),
        // Keep-alive: two requests on one connection, then a malformed head.
        exact(
            "/hello",
            cat(&[&get_keep("/hello"), &get_keep("/hello"), b"\x01\x02 nonsense\r\n\r\n"]),
            cat(&[
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 23\r\n\r\n",
                plain::HELLO,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 23\r\n\r\n",
                plain::HELLO,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ]),
        ),
    ]
}

/// The response the testbed sends for an interop page, `Connection: close`.
fn interop_bytes(path: &str, query: &str) -> Vec<u8> {
    use std::fmt::Write as _;
    let page = teapot_testbed::endpoints::interop::render(path, query).expect("an interop page");
    let mut head = teapot_testbed::server::status_line(page.status);
    for (n, v) in &page.headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    let _ = write!(
        head,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        page.body.len()
    );
    cat(&[head.as_bytes(), &page.body])
}

fn check_bomb(got: &[u8]) -> Result<(), String> {
    let (head, body) = split_head(got)?;
    if !head.contains("Content-Encoding: gzip") || !head.contains("X-Decoded-Length: 2097152") {
        return Err("bomb headers".to_owned());
    }
    if !head.contains(&format!("Content-Length: {}", body.len())) || body.len() > 16 * 1024 {
        return Err(format!("bomb wire size {}", body.len()));
    }
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(body)
        .read_to_end(&mut decoded)
        .map_err(|e| e.to_string())?;
    (decoded.len() == 2 * 1024 * 1024 && decoded.iter().all(|b| *b == 0))
        .then_some(())
        .ok_or_else(|| "bomb decoded wrong".to_owned())
}

#[test]
fn the_catalogue_covers_every_route() {
    let covered: BTreeSet<&str> = catalogue().iter().map(|c| c.path).collect();
    let routes: BTreeSet<&str> = ROUTES.iter().map(|r| r.path).collect();
    assert_eq!(covered, routes);
}

// ---------------------------------------------------------------------------
// Loopback
// ---------------------------------------------------------------------------

/// Hang guard for waits and reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

/// How long the client reads the answer of `case`: the quiet window of a
/// [`ReadMode::Quiet`] case, else the hang guard.
const fn read_limit(case: &Case) -> Duration {
    match case.read {
        ReadMode::Quiet(d) => d,
        _ => TIMEOUT,
    }
}

/// Send `case` over a blocking socket (or anything `Read + Write`) and read the
/// answer as the case says. The socket under `io` is bounded by
/// [`read_limit`]; `restart` starts that bound again once the request is sent
/// (a TLS handshake happens inside the send), so it counts the read only.
fn run_blocking<S: Read + Write>(io: &mut S, case: &Case, restart: &dyn Fn(&S)) -> Vec<u8> {
    io.write_all(&case.request).expect("send request");
    io.flush().expect("flush");
    restart(io);
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let started = Instant::now();
    let limit = read_limit(case);
    loop {
        let left = limit.saturating_sub(started.elapsed());
        if left.is_zero() {
            break;
        }
        match io.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                break;
            }
            Err(e) => panic!("{}: read failed: {e}", case.path),
        }
        if let ReadMode::AtLeast(n) = case.read
            && got.len() >= n
        {
            break;
        }
    }
    if matches!(case.read, ReadMode::ToEof) {
        assert!(
            started.elapsed() < TIMEOUT,
            "{}: the server did not close",
            case.path
        );
    }
    got
}

fn send_plain(addr: SocketAddr, case: &Case) -> Vec<u8> {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), read_limit(case));
    s.set_nodelay(true).expect("nodelay");
    run_blocking(&mut s, case, &Bounded::restart)
}

fn rustls_client(ca: &rustls_pki_types::CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).expect("root");
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

fn send_tls(
    addr: SocketAddr,
    config: &Arc<rustls::ClientConfig>,
    name: &str,
    case: &Case,
) -> Vec<u8> {
    let sock = bounded_within(TcpStream::connect(addr).expect("connect"), read_limit(case));
    let name = rustls_pki_types::ServerName::try_from(name.to_owned()).expect("name");
    let conn = rustls::ClientConnection::new(Arc::clone(config), name).expect("client");
    let mut tls = rustls::StreamOwned::new(conn, sock);
    run_blocking(&mut tls, case, &|s: &rustls::StreamOwned<
        rustls::ClientConnection,
        Bounded<TcpStream>,
    >| s.sock.restart())
}

/// Wait until `f` holds for the recorder, or fail after [`TIMEOUT`].
fn eventually(recorder: &Recorder, what: &str, f: impl Fn(&[ConnRecord]) -> bool) {
    let started = Instant::now();
    while !f(&recorder.connections()) {
        assert!(started.elapsed() < TIMEOUT, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn every_endpoint_over_loopback() {
    let testbed = Testbed::start().expect("start");
    let cases = catalogue();
    for case in &cases {
        let got = send_plain(testbed.http_addr(), case);
        case.verify(&got);
    }
    // Every connection was recorded and has ended, including the ones the
    // client closed while the server was still writing or waiting.
    let rec = testbed.recorder().clone();
    eventually(&rec, "every connection ended", |c| {
        c.len() == cases.len() && c.iter().all(|r| r.ended)
    });
    for (r, case) in rec.connections().iter().zip(&cases) {
        assert!(!r.tls);
        assert_eq!(r.local, testbed.http_addr());
        assert!(r.peer.ip().is_loopback());
        assert!(r.bytes_in > 0, "{}", case.path);
        if matches!(case.read, ReadMode::AtLeast(_) | ReadMode::Quiet(_)) {
            assert!(
                r.peer_closed,
                "{}: the server noticed the client leave",
                case.path
            );
        }
    }
    testbed.shutdown();
}

#[test]
fn every_endpoint_over_tls_on_loopback() {
    let testbed = Testbed::start().expect("start");
    let config = rustls_client(testbed.ca_der());
    for name in ["localhost", "127.0.0.1"] {
        for case in catalogue() {
            let got = send_tls(testbed.https_addr(), &config, name, &case);
            case.verify(&got);
        }
    }
    let conns = testbed.recorder().connections();
    assert!(
        conns
            .iter()
            .all(|r| r.tls && r.local == testbed.https_addr())
    );
}

#[test]
fn the_recorder_counts_what_reached_the_origin() {
    let testbed = Testbed::start().expect("start");
    let rec = testbed.recorder().clone();
    assert_eq!(
        rec.connection_count(),
        0,
        "nothing has reached the origin yet"
    );
    assert_eq!(rec.bytes_in(), 0);

    let request = cat(&[&get_keep("/hello"), &get("/echo")]);
    let case = with("/hello", request.clone(), ReadMode::ToEof, |_| Ok(()));
    let got = send_plain(testbed.http_addr(), &case);
    eventually(&rec, "the connection ended", |c| c.len() == 1 && c[0].ended);
    let r = &rec.connections()[0];
    assert_eq!(r.id, 0);
    assert_eq!(r.requests, 2);
    assert_eq!(r.targets, ["GET /hello", "GET /echo"]);
    assert_eq!(r.bytes_in, request.len() as u64);
    assert_eq!(r.bytes_out, got.len() as u64);
    assert!(!r.peer_closed, "the server closed first");
    assert_eq!(rec.request_count(), 2);

    // A connection that sends nothing is still recorded, with zero bytes.
    let s = TcpStream::connect(testbed.http_addr()).expect("connect");
    drop(s);
    eventually(&rec, "the empty connection", |c| c.len() == 2 && c[1].ended);
    let r = &rec.connections()[1];
    assert_eq!((r.bytes_in, r.requests, r.peer_closed), (0, 0, true));
}

#[test]
fn binds_loopback_only() {
    for ip in ["0.0.0.0", "::", "192.0.2.10"] {
        let ip: IpAddr = ip.parse().expect("ip");
        let options = Options {
            ips: vec![ip],
            ..Options::default()
        };
        assert!(
            matches!(Testbed::start_with(options), Err(StartError::Bind(_))),
            "{ip} was accepted"
        );
    }
    let testbed = Testbed::start().expect("start");
    let ours = testbed
        .listeners()
        .iter()
        .map(|l| l.addr)
        .collect::<Vec<_>>();
    assert_eq!(ours.len(), 2);
    // Every listening TCP socket of this process (the same view as
    // `ss -ltnp`, filtered to our pid) is on a loopback address, and the
    // testbed's two are among them.
    let listening = own_listeners();
    for addr in &ours {
        assert!(
            listening.contains(addr),
            "{addr} not listening: {listening:?}"
        );
    }
    for addr in &listening {
        assert!(addr.ip().is_loopback(), "non-loopback listener {addr}");
    }
}

#[test]
fn ipv6_loopback_when_available() {
    let options = Options {
        ips: server::LOOPBACKS.to_vec(),
        ..Options::default()
    };
    let testbed = match Testbed::start_with(options) {
        Ok(t) => t,
        Err(StartError::Io {
            what: "bind",
            source,
        }) if source.kind() == ErrorKind::AddrNotAvailable => {
            eprintln!("no IPv6 loopback here; skipped");
            return;
        }
        Err(e) => panic!("start: {e}"),
    };
    let v6 = testbed
        .listeners()
        .iter()
        .filter(|l| l.addr.is_ipv6())
        .count();
    assert_eq!(v6, 2);
    let hello = &catalogue()[1];
    for l in testbed.listeners() {
        if l.tls {
            let config = rustls_client(testbed.ca_der());
            hello.verify(&send_tls(l.addr, &config, "localhost", hello));
        } else {
            hello.verify(&send_plain(l.addr, hello));
        }
    }
}

#[test]
fn shutdown_leaves_no_listener_and_no_thread() {
    let testbed = Testbed::start().expect("start");
    let prefix = testbed.thread_prefix().to_owned();
    let addrs: Vec<SocketAddr> = testbed.listeners().iter().map(|l| l.addr).collect();
    let held = inodes_listening_on(&addrs);
    assert_eq!(held.len(), addrs.len(), "the testbed's sockets are open");
    assert!(
        !threads_named(&prefix).is_empty(),
        "the testbed's threads exist while it runs"
    );

    // Connections that would never end by themselves: an endless body nobody
    // reads, a stall, and an open event stream.
    let mut open = Vec::new();
    for target in ["/endless", "/stall", "/sse?interval_ms=10"] {
        let mut s = TcpStream::connect(testbed.http_addr()).expect("connect");
        s.write_all(&get_keep(target)).expect("send");
        open.push(s);
    }
    let rec = testbed.recorder().clone();
    eventually(&rec, "three requests", |c| {
        c.iter().map(|r| r.requests).sum::<u64>() == 3
    });

    let started = Instant::now();
    testbed.shutdown();
    assert!(
        started.elapsed() < TIMEOUT,
        "shutdown took {:?}",
        started.elapsed()
    );

    assert_eq!(
        threads_named_gone(&prefix),
        Vec::<String>::new(),
        "threads left behind"
    );
    // The testbed's own sockets are gone. A connect to the old address is no
    // proof: another test may have been handed the freed port by the kernel.
    assert!(!any_still_open(&held), "{addrs:?} still listening");
    assert!(
        rec.connections().iter().all(|r| r.ended),
        "a connection task outlived shutdown"
    );
    // The open connections were closed by the server.
    for s in open {
        let mut s = bounded_within(s, TIMEOUT);
        let mut sink = vec![0u8; 1 << 20];
        let ended = loop {
            match s.read(&mut sink) {
                Ok(0) => break true,
                Ok(_) => {}
                Err(e) => break e.kind() == ErrorKind::ConnectionReset,
            }
        };
        assert!(ended, "a client connection stayed open after shutdown");
    }
}

#[test]
fn dropping_the_testbed_shuts_it_down() {
    let testbed = Testbed::start().expect("start");
    let prefix = testbed.thread_prefix().to_owned();
    let addrs: Vec<SocketAddr> = testbed.listeners().iter().map(|l| l.addr).collect();
    let held = inodes_listening_on(&addrs);
    assert_eq!(held.len(), addrs.len(), "the testbed's sockets are open");
    drop(testbed);
    assert_eq!(threads_named_gone(&prefix), Vec::<String>::new());
    // What shutting down means is that the testbed's own sockets are closed.
    // A connect to the old address proves nothing: the kernel may already have
    // handed the freed port to another listener, which then accepts.
    assert!(!any_still_open(&held), "{addrs:?} still listening");
}

/// The freed port of a dropped testbed is bound by someone else on purpose:
/// a connect to the old address now succeeds, and the check must still say
/// the testbed is gone, because it follows the testbed's own sockets.
#[test]
fn a_new_listener_on_the_freed_port_does_not_fool_the_shutdown_check() {
    let testbed = Testbed::start().expect("start");
    let prefix = testbed.thread_prefix().to_owned();
    let addr = testbed.http_addr();
    let held = inodes_listening_on(&[addr]);
    assert_eq!(held.len(), 1, "the testbed's socket is open");
    drop(testbed);
    assert_eq!(threads_named_gone(&prefix), Vec::<String>::new());
    // Another listener takes the very port. The port was only just freed, so
    // a bind can meet a short delay in the kernel; retry on a condition.
    let deadline = Instant::now() + TIMEOUT;
    let squatter = loop {
        match std::net::TcpListener::bind(addr) {
            Ok(l) => break l,
            Err(e) if Instant::now() < deadline && e.kind() == ErrorKind::AddrInUse => {
                std::thread::yield_now();
            }
            Err(e) => panic!("bind {addr}: {e}"),
        }
    };
    assert!(
        TcpStream::connect(addr).is_ok(),
        "the squatter accepts a connect at the old address"
    );
    assert!(
        inodes_listening_on(&[addr]).len() == 1,
        "the squatter listens"
    );
    assert!(
        !any_still_open(&held),
        "the squatter was taken for the testbed"
    );
    drop(squatter);
}

/// Inodes of this process's listening sockets on exactly these addresses.
fn inodes_listening_on(addrs: &[SocketAddr]) -> BTreeSet<String> {
    own_listener_inodes()
        .into_iter()
        .filter(|(addr, _)| addrs.contains(addr))
        .map(|(_, inode)| inode)
        .collect()
}

/// Whether any of these socket inodes is still a listening socket of this
/// process. An inode names one socket for its whole life, so another
/// listener on the same port has a different one.
fn any_still_open(held: &BTreeSet<String>) -> bool {
    own_listener_inodes()
        .iter()
        .any(|(_, inode)| held.contains(inode))
}

/// Names of this process's threads that start with `prefix`, after giving
/// runtime workers that are still exiting up to [`TIMEOUT`] to disappear
/// (a hang guard: on a slow runner the exit can trail the join by a moment).
fn threads_named_gone(prefix: &str) -> Vec<String> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let left = threads_named(prefix);
        if left.is_empty() || Instant::now() >= deadline {
            return left;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Names of this process's threads that start with `prefix`.
fn threads_named(prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").expect("/proc/self/task") {
        let path = task.expect("task").path().join("comm");
        if let Ok(name) = std::fs::read_to_string(path) {
            let name = name.trim_end().to_owned();
            if name.starts_with(prefix) {
                out.push(name);
            }
        }
    }
    out
}

/// Local addresses of this process's listening TCP sockets, read from
/// `/proc/self/fd` and `/proc/net/tcp{,6}` (what `ss -ltnp` shows for our pid).
fn own_listeners() -> Vec<SocketAddr> {
    own_listener_inodes().into_iter().map(|(a, _)| a).collect()
}

/// Like [`own_listeners`], with each socket's inode.
fn own_listener_inodes() -> Vec<(SocketAddr, String)> {
    let mut inodes = BTreeSet::new();
    for fd in std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd")
        .flatten()
    {
        if let Ok(target) = std::fs::read_link(fd.path())
            && let Some(inode) = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
        {
            inodes.insert(inode.to_owned());
        }
    }
    let mut out = Vec::new();
    for (table, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" || !inodes.contains(cols[9]) {
                continue;
            }
            out.push((parse_proc_addr(cols[1], v6), cols[9].to_owned()));
        }
    }
    out
}

fn parse_proc_addr(field: &str, v6: bool) -> SocketAddr {
    let (ip, port) = field.split_once(':').expect("addr:port");
    let port = u16::from_str_radix(port, 16).expect("port");
    let words: Vec<u32> = (0..ip.len() / 8)
        .map(|i| u32::from_str_radix(&ip[i * 8..i * 8 + 8], 16).expect("hex"))
        .collect();
    // Each 32-bit word is in host (little-endian) order.
    let bytes: Vec<u8> = words
        .iter()
        .flat_map(|w| w.swap_bytes().to_be_bytes())
        .collect();
    let ip: IpAddr = if v6 {
        let b: [u8; 16] = bytes.try_into().expect("16 bytes");
        b.into()
    } else {
        let b: [u8; 4] = bytes.try_into().expect("4 bytes");
        b.into()
    };
    SocketAddr::new(ip, port)
}

#[test]
fn proc_address_parsing() {
    assert_eq!(
        parse_proc_addr("0100007F:1F90", false),
        "127.0.0.1:8080".parse().expect("addr")
    );
    assert_eq!(
        parse_proc_addr("00000000000000000000000001000000:0050", true),
        "[::1]:80".parse().expect("addr")
    );
}

// ---------------------------------------------------------------------------
// Lab runtime, virtual TCP
// ---------------------------------------------------------------------------

/// Per client: case index (+1000 over TLS), bytes received, virtual end time.
type Answers = Vec<(usize, Vec<u8>, u64)>;

/// What one lab run saw: per case its index, the bytes received and the virtual
/// time the client finished; then the recorder's view of every connection.
#[derive(Debug, PartialEq, Eq)]
struct LabTrace {
    answers: Answers,
    connections: Vec<(u64, bool, u64, u64, u64, bool)>,
}

const ORIGIN: &str = "127.0.0.1:80";
const ORIGIN_TLS: &str = "127.0.0.1:443";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

/// Run `case` over any async stream, reading as the case says.
async fn run_async<S: AsyncRead + AsyncWrite + Unpin>(cx: &Cx, io: &mut S, case: &Case) -> Vec<u8> {
    io.write_all(&case.request).await.expect("send request");
    io.flush().await.expect("flush");
    let mut got = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    let deadline = match case.read {
        ReadMode::Quiet(d) => d,
        _ => TIMEOUT,
    };
    let start = cx.now();
    loop {
        let elapsed = Duration::from_nanos(cx.now().as_nanos() - start.as_nanos());
        let left = deadline.saturating_sub(elapsed);
        if left.is_zero() {
            break;
        }
        match asupersync::time::timeout(cx.now(), left, io.read(&mut buf)).await {
            Err(_) | Ok(Ok(0)) => break,
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                break;
            }
            Ok(Err(e)) => panic!("{}: read failed: {e}", case.path),
        }
        if let ReadMode::AtLeast(n) = case.read
            && got.len() >= n
        {
            break;
        }
    }
    got
}

/// The lab scenario: a plain and a TLS testbed listener on virtual TCP, and one
/// concurrent client per case (each case once in plain text, `tls_cases` of
/// them again over TLS). Every client checks its answer; the trace records what
/// arrived and when.
async fn lab_catalogue(cx: Cx, cases: Arc<Vec<Case>>, tls_cases: Vec<usize>) -> LabTrace {
    let pki = tls::mint(KeyAlg::Ed25519).expect("mint");
    let connector = TlsConnector::builder()
        .add_root_certificate(&Certificate::from_der(pki.ca_der.to_vec()))
        .build()
        .expect("connector");
    let recorder = Recorder::new();
    let plain_listener = VirtualTcpListener::new(addr(ORIGIN));
    let tls_listener = VirtualTcpListener::new(addr(ORIGIN_TLS));
    let plain_in = plain_listener.injector();
    let tls_in = tls_listener.injector();
    let mut servers = Vec::new();
    for (listener, tls) in [
        (plain_listener, None),
        (tls_listener, Some(pki.acceptor.clone())),
    ] {
        let recorder = recorder.clone();
        servers.push(
            cx.spawn(move |cx| async move {
                name_task(&cx, "testbed accept loop");
                server::serve(cx, listener, tls, recorder).await;
            })
            .expect("spawn server"),
        );
    }

    let answers: Arc<Mutex<Answers>> = Arc::default();
    let mut clients = Vec::new();
    let jobs = (0..cases.len())
        .map(|i| (i, false))
        .chain(tls_cases.into_iter().map(|i| (i, true)));
    for (n, (i, tls)) in jobs.enumerate() {
        let cases = Arc::clone(&cases);
        let answers = Arc::clone(&answers);
        let connector = connector.clone();
        let (inject, origin) = if tls {
            (tls_in.clone(), ORIGIN_TLS)
        } else {
            (plain_in.clone(), ORIGIN)
        };
        let client = SocketAddr::new(
            addr(ORIGIN).ip(),
            40_000 + u16::try_from(n).expect("few clients"),
        );
        clients.push(
            cx.spawn(move |cx| async move {
                name_task(&cx, format!("client {n} {}", cases[i].path));
                let (near, far) = VirtualTcpStream::pair(client, addr(origin));
                inject.inject(far, client);
                let case = &cases[i];
                let got = if tls {
                    let mut stream = connector
                        .connect("localhost", near)
                        .await
                        .expect("tls handshake");
                    run_async(&cx, &mut stream, case).await
                } else {
                    let mut near = near;
                    run_async(&cx, &mut near, case).await
                };
                case.verify(&got);
                answers.lock().expect("answers").push((
                    i + if tls { 1000 } else { 0 },
                    got,
                    cx.now().as_nanos(),
                ));
            })
            .expect("spawn client"),
        );
    }
    for mut c in clients {
        c.join(&cx).await.expect("client");
    }
    // Let the connection tasks see their clients go, then stop the servers.
    asupersync::time::sleep(cx.now(), Duration::from_millis(100)).await;
    for s in &servers {
        s.abort();
    }
    for mut s in servers {
        let _ = s.join(&cx).await;
    }
    let connections = recorder
        .connections()
        .iter()
        .map(|r| {
            (
                r.id,
                r.tls,
                r.bytes_in,
                r.bytes_out,
                r.requests,
                r.peer_closed,
            )
        })
        .collect();
    let answers = std::mem::take(&mut *answers.lock().expect("answers"));
    LabTrace {
        answers,
        connections,
    }
}

/// Indices of a few cases to repeat over TLS in the lab.
fn tls_subset(cases: &[Case]) -> Vec<usize> {
    let wanted = [
        "/hello",
        "/echo",
        "/chunked/odd",
        "/ws",
        "/malformed/no-framing",
    ];
    wanted
        .iter()
        .filter_map(|p| cases.iter().position(|c| c.path == *p))
        .collect()
}

#[test]
fn every_endpoint_under_the_lab_runtime() {
    let cases = Arc::new(catalogue());
    let tls = tls_subset(&cases);
    let lab = Lab::new("testbed catalogue").max_steps(2_000_000);
    let run = lab.run(1, move |cx| lab_catalogue(cx, cases, tls));
    let n = catalogue().len() + 5;
    assert_eq!(run.output.answers.len(), n);
    assert_eq!(
        run.output.connections.len(),
        n,
        "one recorded connection per client"
    );
    assert!(run.report.quiescent);
}

#[test]
fn the_lab_catalogue_is_deterministic_per_seed() {
    // Two virtual workers so the seed has interleavings to choose from. The
    // bomb is left out: it is deterministic but costs CPU on every run.
    let cases: Vec<Case> = catalogue()
        .into_iter()
        .filter(|c| c.path != "/bomb")
        .collect();
    let tls = tls_subset(&cases);
    let cases = Arc::new(cases);
    let lab = Lab::new("testbed catalogue, seeded")
        .workers(2)
        .max_steps(2_000_000);
    let summary = SeedLoop::new(0..12).check(|seed| {
        let cases = Arc::clone(&cases);
        let tls = tls.clone();
        lab.run(seed, move |cx| lab_catalogue(cx, cases, tls))
    });
    assert!(summary.distinct_schedules >= 2, "{summary:?}");
}

/// Plan 7.3's sequence against the testbed: an order succeeds, the same order
/// replayed with `items[0].qty=-1` fails with a 500, and the failure is visible
/// in what the origin received (`/echo/json`) and in a 5xx filter. A request to
/// the second virtual host is distinguishable from the main one.
#[test]
fn the_plan_7_3_sequence_runs_against_the_orders_endpoints() {
    let testbed = Testbed::start().expect("start");
    let addr = testbed.http_addr();
    let send = |req: Vec<u8>| {
        let case = with("/v1/orders", req, ReadMode::ToEof, |_| Ok(()));
        send_plain(addr, &case)
    };
    let original = r#"{"items":[{"sku":"tea","qty":2}],"note":"x"}"#;
    let edited = r#"{"items":[{"sku":"tea","qty":-1}],"note":"x"}"#;
    let first = send(post_json("/v1/orders", "testbed", original));
    check_orders(&first, 200, r#""total_qty":2"#).expect("original");
    let replay = send(post_json("/v1/orders", "testbed", edited));
    check_orders(&replay, 500, "quantity -1 below zero for items[0]").expect("replay");
    let echoed = send(post_json("/echo/json", "testbed", edited));
    let (_, body) = split_head(&echoed).expect("head");
    let v: serde_json::Value = serde_json::from_slice(body).expect("json");
    assert_eq!(v["body"], edited, "the edit is what the origin saw");
    let other = send(
        format!(
            "GET /hello HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            orders::OTHER_HOST
        )
        .into_bytes(),
    );
    assert!(String::from_utf8_lossy(&other).ends_with("hello from the other host\n"));
    let main = send(get("/hello"));
    assert!(String::from_utf8_lossy(&main).ends_with("hello from the testbed\n"));
    testbed.shutdown();
}

/// The second virtual host over TLS: the leaf covers its name.
#[test]
fn the_other_host_is_covered_by_the_tls_leaf() {
    let testbed = Testbed::start().expect("start");
    let config = rustls_client(testbed.ca_der());
    let case = with(
        "/hello",
        format!(
            "GET /hello HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            orders::OTHER_HOST
        )
        .into_bytes(),
        ReadMode::ToEof,
        |got| {
            String::from_utf8_lossy(got)
                .ends_with("hello from the other host\n")
                .then_some(())
                .ok_or_else(|| "wrong host".to_owned())
        },
    );
    case.verify(&send_tls(
        testbed.https_addr(),
        &config,
        orders::OTHER_HOST,
        &case,
    ));
    testbed.shutdown();
}
