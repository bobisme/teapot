//! Blind fixtures (bn-283t, plan 9.12): a callback is the only sign of the flaw.
//!
//! The endpoints call back to an address in the request, for the blind
//! checks (`ssrf.oob`, `xxe.oob`, `cmdi.oob`, `ssti.oob`) and their
//! out-of-band server.
//!
//! # Safety
//!
//! Nothing here acts until a test calls [`configure`] in the testbed's own
//! process, and then only toward the loopback addresses it names: an HTTP
//! URL whose host is a literal `ip:port` on that list is fetched (one `GET`
//! of its path, `Connection: close`), and a DNS name is looked up with one
//! `A` query sent to the one configured DNS address (`resolve` sends it as
//! a recursive resolver would). Names are never resolved, no shell runs, no XML parser runs, no template is evaluated,
//! and every answer is the same `ok`, so only the callback tells a flaw.
//! Each call goes out from the configured source address (a test binds
//! `127.0.0.2`, so a callback is told from the engine's own `127.0.0.1`).
//! With `defer`, calls are queued instead and [`flush`] makes them: a
//! callback that comes after the scan has ended.
//!
//! These routes are outside the `/app/vuln/` catalogue (`active.rs`), so the
//! suites that scan it are not changed; `crates/teapot/tests/cli/oob_blind.rs`
//! scans them.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/blind/fetch` | PLANTED SSRF: fetches the query field `url` |
//! | `GET /app/blind/fetchhex` | Fetches the URL the query field `u` holds as hex (an encoded URL is not the label as sent), then holds its answer 300 ms, so its callback is certainly before the client's next send |
//! | `POST /app/blind/xml` | PLANTED XXE: fetches the first `SYSTEM "..."` id of the body |
//! | `GET /app/blind/lookup` | PLANTED command injection: the query field `host` as `ping -c 1 <host>` would run it, simulated: after a separator only `nslookup NAME` (one DNS query) or `curl -s URL` (one fetch) does anything |
//! | `GET /app/blind/greet` | PLANTED template injection: an `<esi:include src="...">` or a Smarty `{fetch file="..."}` in the query field `name` is fetched |
//! | `GET /app/blind/safe` | Control: takes `url` and never calls anything |
//! | `GET /app/blind/unfurl` | A path that fetches every URL it sees (a proxy or link unfurler in front of the app, bn-76hd): every query field whose value is an `http://` URL is fetched, whatever its name |
//! | `POST /app/blind/xmlscan` | A proxy that reads XML bodies and not the query (review th-366m2l): every `http://` URL anywhere in the body is fetched; the app behind resolves no entity |
//! | `POST /app/blind/jsonscan` | The same for JSON bodies: every `http://` URL anywhere in the body is fetched |
//! | `GET /app/blind/hdrscan` | The same for headers: every `http://` URL in any header's value is fetched, the query never |
//! | `GET /app/blind/unfurlfirst` | An unfurler whose queue reorders (review th-3jbqc1): the URL of the first query field is fetched at once, the URLs of the other fields are queued until `flush`, whatever `defer` says |
//! | `GET /app/blind/fetchcred` | PLANTED SSRF that leaks a credential (review th-zpzef8): fetches the query field `url` twice, its query each time padded with `x` so that a URL password of the target's own (`https://alice:TopSecret123@host/`, then with `%40` for the `@`) ends at the 256th byte of the request target |
//! | `GET /app/blind/fetchflip` | PLANTED SSRF that switches the caller's principal and back (bn-3gsw1, review th-2gopp4): a request whose query field `url` is an `http://` URL with a literal address fetches it, and the caller's session (its `sid` cookie) then belongs to `bob`, so a page that names the logged-in user (`/app/me/identity`) names bob after it; the caller's next request here gives the session back to `alice` |
//! | `GET /app/blind/resolve` | PLANTED SSRF by name (bn-bpe4): the host name of the query field `url` (an `http://` or `https://` URL, or a bare name) is looked up as a recursive resolver asks: one `A` query with a random id, no recursion asked, an EDNS0 OPT record and the name in mixed case; a literal address is not looked up and nothing is fetched |

use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use super::auth::{Form, Out};
use super::router::{AppRoute, Call};
use crate::server::{Conn, Next, Request, Stream};

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/blind/fetch",
        "fetch",
        "PLANTED SSRF: fetches url",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/fetchhex",
        "fetchhex",
        "fetches the hex-encoded URL u",
    ),
    AppRoute::new(
        "POST",
        "/app/blind/xml",
        "xml",
        "PLANTED XXE: fetches the external entity's system id",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/lookup",
        "lookup",
        "PLANTED command injection: a simulated nslookup or curl",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/greet",
        "greet",
        "PLANTED template injection: an ESI include or Smarty fetch",
    ),
    AppRoute::new("GET", "/app/blind/safe", "safe", "control: never calls out"),
    AppRoute::new(
        "GET",
        "/app/blind/unfurl",
        "unfurl",
        "fetches every http:// URL of the query, whatever the field",
    ),
    AppRoute::new(
        "POST",
        "/app/blind/xmlscan",
        "xmlscan",
        "fetches every http:// URL of an XML body, never the query",
    ),
    AppRoute::new(
        "POST",
        "/app/blind/jsonscan",
        "jsonscan",
        "fetches every http:// URL of a JSON body, never the query",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/hdrscan",
        "hdrscan",
        "fetches every http:// URL of a header value, never the query",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/unfurlfirst",
        "unfurlfirst",
        "fetches the first query field's URL, queues the others",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/fetchcred",
        "fetchcred",
        "PLANTED SSRF: fetches url twice with a credential of its own",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/fetchflip",
        "fetchflip",
        "PLANTED SSRF: fetches url as bob, then the caller is alice again",
    ),
    AppRoute::new(
        "GET",
        "/app/blind/resolve",
        "resolve",
        "PLANTED SSRF by name: resolves the host name of url",
    ),
];

/// Most bytes of a field or body read.
const MAX_INPUT: usize = 8 * 1024;
/// How long one call may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(2);
/// Most calls queued with `defer`.
const MAX_QUEUED: usize = 64;
/// bn-76hd: most URLs a scanning fixture fetches from one request.
const MAX_URLS: usize = 16;
/// bn-76hd: how long `fetchhex` holds its answer after its call: far more
/// than a mint's round trip, so a test can rely on the callback coming
/// before the next send by more than the clocks' uncertainty.
const HOLD: Duration = Duration::from_millis(300);

/// Where the blind fixtures may call back, set by a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blind {
    /// The HTTP addresses a URL may name (loopback only).
    pub allow: Vec<SocketAddr>,
    /// The one DNS address a name is looked up at (loopback only).
    pub dns: Option<SocketAddr>,
    /// The source address of every call (loopback only).
    pub from: IpAddr,
    /// Queue the calls until [`flush`] instead of making them.
    pub defer: bool,
}

/// One call the fixtures make.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Callback {
    Fetch {
        to: SocketAddr,
        path: String,
    },
    Lookup {
        name: String,
    },
    /// bn-bpe4: the query a recursive resolver sends for `name`.
    Resolve {
        name: String,
    },
}

#[derive(Default)]
struct Config {
    blind: Option<Blind>,
    queued: Vec<Callback>,
    made: u64,
}

static CONFIG: Mutex<Config> = Mutex::new(Config {
    blind: None,
    queued: Vec::new(),
    made: 0,
});

fn config<R>(f: impl FnOnce(&mut Config) -> R) -> R {
    f(&mut CONFIG.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Turns the fixtures on with `blind`, or off with `None`; queued calls are
/// dropped.
///
/// # Errors
///
/// An address that is not loopback: nothing changes.
pub fn configure(blind: Option<Blind>) -> Result<(), &'static str> {
    if let Some(b) = &blind {
        let loopback = b.allow.iter().all(|a| a.ip().is_loopback())
            && b.dns.is_none_or(|a| a.ip().is_loopback())
            && b.from.is_loopback();
        if !loopback {
            return Err("the blind fixtures call only loopback addresses");
        }
    }
    config(|c| {
        c.blind = blind;
        c.queued.clear();
        c.made = 0;
    });
    Ok(())
}

/// Makes the queued calls (with `defer`); how many.
#[allow(
    clippy::must_use_candidate,
    reason = "a test may flush without counting"
)]
pub fn flush() -> usize {
    let (blind, queued) = config(|c| (c.blind.clone(), std::mem::take(&mut c.queued)));
    let Some(blind) = blind else {
        return 0;
    };
    let n = queued.len();
    for call in queued {
        make(&blind, &call);
    }
    n
}

/// bn-76hd: the calls queued and not yet made (with `defer`): a test reads
/// it to know a payload reached the fixture.
#[must_use]
pub fn queued() -> usize {
    config(|c| c.queued.len())
}

/// Calls made since the fixtures were configured (a test reads it to know
/// a fixture acted).
#[must_use]
pub fn made() -> u64 {
    config(|c| c.made)
}

/// The `ip:port` and path of an `http://` URL whose host is a literal
/// address; `None` for anything else (a name is never resolved).
fn http_target(url: &str) -> Option<(SocketAddr, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest
        .find('/')
        .map_or((rest, "/"), |at| (&rest[..at], &rest[at..]));
    let to: SocketAddr = authority.parse().ok()?;
    let path: String = path.chars().take_while(char::is_ascii_graphic).collect();
    Some((to, path))
}

/// Queues or makes `call` when the configuration allows it.
fn call(call: Callback) {
    call_or_queue(call, false);
}

/// As [`call`]; `queue` queues it whatever `defer` says (bn-76hd).
fn call_or_queue(call: Callback, queue: bool) {
    let blind = config(|c| c.blind.clone());
    let Some(blind) = blind else {
        return;
    };
    let allowed = match &call {
        Callback::Fetch { to, .. } => blind.allow.contains(to),
        Callback::Lookup { .. } | Callback::Resolve { .. } => blind.dns.is_some(),
    };
    if !allowed {
        return;
    }
    if blind.defer || queue {
        config(|c| {
            if c.queued.len() < MAX_QUEUED {
                c.queued.push(call);
            }
        });
        return;
    }
    make(&blind, &call);
}

fn make(blind: &Blind, call: &Callback) {
    let done = match call {
        Callback::Fetch { to, path } => fetch(blind.from, *to, path),
        Callback::Lookup { name } => blind
            .dns
            .map_or(Ok(()), |dns| lookup(blind.from, dns, name)),
        Callback::Resolve { name } => blind.dns.map_or(Ok(()), |dns| {
            resolver_query(name, query_id())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a bad name"))
                .and_then(|query| send_query(blind.from, dns, &query))
        }),
    };
    if done.is_ok() {
        config(|c| c.made += 1);
    }
}

/// One `GET path` to `to` from `from`; the answer's head is read so the
/// server has the whole request before the connection closes.
fn fetch(from: IpAddr, to: SocketAddr, path: &str) -> io::Result<()> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(to),
        socket2::Type::STREAM,
        None,
    )?;
    socket.bind(&SocketAddr::new(from, 0).into())?;
    socket.connect_timeout(&to.into(), CALL_TIMEOUT)?;
    let mut stream: TcpStream = socket.into();
    stream.set_read_timeout(Some(CALL_TIMEOUT))?;
    stream.set_write_timeout(Some(CALL_TIMEOUT))?;
    stream.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {to}\r\nUser-Agent: testbed-blind\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )?;
    let mut head = Vec::new();
    let mut buf = [0_u8; 512];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 4096 {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    Ok(())
}

/// One DNS `A` query for `name` to `dns` from `from`, answer read or not.
fn lookup(from: IpAddr, dns: SocketAddr, name: &str) -> io::Result<()> {
    let mut query = vec![0x28, 0x3b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    push_name(&mut query, name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a bad name"))?;
    query.extend_from_slice(&[0, 1, 0, 1]);
    send_query(from, dns, &query)
}

/// `name` as DNS labels, ended by the root label; `None` for a label that
/// is empty or longer than 63 bytes.
fn push_name(query: &mut Vec<u8>, name: &str) -> Option<()> {
    for part in name.trim_end_matches('.').split('.') {
        let len = u8::try_from(part.len())
            .ok()
            .filter(|n| (1..=63).contains(n))?;
        query.push(len);
        query.extend_from_slice(part.as_bytes());
    }
    query.push(0);
    Some(())
}

/// bn-bpe4: an id that differs from query to query, as a resolver's does
/// (not a secret here: the server matches no answer).
fn query_id() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let [a, b, ..] = nanos.to_le_bytes();
    u16::from_le_bytes([a, b]) ^ NEXT.fetch_add(0x9e37, Ordering::Relaxed)
}

/// bn-bpe4: the `A` query a recursive resolver sends to an authoritative
/// server for `name`: the id given, no recursion asked (RD clear), the
/// name in mixed case (0x20: every other letter upper case) and an EDNS0
/// OPT record (a 1232-byte payload, no flags). `None` for a bad name.
fn resolver_query(name: &str, id: u16) -> Option<Vec<u8>> {
    let mut query = id.to_be_bytes().to_vec();
    // Flags 0 (a standard query, RD clear); one question, one additional.
    query.extend_from_slice(&[0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    let mut upper = false;
    let mixed: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                upper = !upper;
                if upper {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            } else {
                c
            }
        })
        .collect();
    push_name(&mut query, &mixed)?;
    query.extend_from_slice(&[0, 1, 0, 1]);
    // OPT: the root name, type 41, class = the UDP payload size, TTL 0
    // (extended rcode, version 0, no DO), no data.
    query.extend_from_slice(&[0, 0, 41]);
    query.extend_from_slice(&1232_u16.to_be_bytes());
    query.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Some(query)
}

/// bn-bpe4: the host name of `value` (an `http://` or `https://` URL, or a
/// bare name), lowercase; `None` for a literal address or anything that is
/// not a host name of letters, digits, `-` and `.`.
fn host_name(value: &str) -> Option<String> {
    let host = match value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    {
        Some(rest) => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            let authority = authority.rsplit('@').next().unwrap_or(authority);
            if authority.starts_with('[') {
                return None;
            }
            authority.split(':').next().unwrap_or(authority)
        }
        None => value,
    };
    let host = host.trim_end_matches('.');
    let name = !host.is_empty()
        && host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && host.chars().any(|c| c.is_ascii_alphabetic())
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
    name.then(|| host.to_ascii_lowercase())
}

/// Sends `query` to `dns` from `from` over UDP, answer read or not.
fn send_query(from: IpAddr, dns: SocketAddr, query: &[u8]) -> io::Result<()> {
    let socket = UdpSocket::bind(SocketAddr::new(from, 0))?;
    socket.set_read_timeout(Some(CALL_TIMEOUT))?;
    socket.send_to(query, dns)?;
    let mut buf = [0_u8; 512];
    let _ = socket.recv_from(&mut buf);
    Ok(())
}

fn field(source: &[u8], name: &str) -> String {
    Form::parse(source)
        .get(name)
        .unwrap_or("")
        .chars()
        .take(MAX_INPUT)
        .collect()
}

/// The text between `open` and the next `close` after it.
fn between<'a>(text: &'a str, open: &str, close: char) -> Option<&'a str> {
    let at = text.find(open)? + open.len();
    let rest = &text[at..];
    rest.find(close).map(|end| &rest[..end])
}

fn fetch_url(url: &str) {
    if let Some((to, path)) = http_target(url) {
        call(Callback::Fetch { to, path });
    }
}

/// bn-76hd: every `http://` URL in `text`, as a scanner that reads a body
/// or a header finds them: from `http://` to the first space, quote,
/// bracket, shell separator or `\\`; at most [`MAX_URLS`].
fn urls_in(text: &str) -> Vec<&str> {
    let end = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '<'
                    | '>'
                    | '|'
                    | ';'
                    | '&'
                    | '`'
                    | '$'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '\\'
                    | ','
            )
    };
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("http://") {
        let from = &rest[at..];
        let len = from.find(end).unwrap_or(from.len());
        out.push(&from[..len]);
        rest = &from[len..];
        if out.len() == MAX_URLS {
            break;
        }
    }
    out
}

/// Review th-zpzef8: the password the `fetchcred` fixture leaks in its
/// callbacks, never sent by the client.
pub const LEAKED_PASSWORD: &str = "TopSecret123";

/// Review th-zpzef8: the request target `fetchcred` calls for `path` with
/// `tail` (a URL that holds [`LEAKED_PASSWORD`]): the query padded so the
/// password ends at the 256th byte.
fn padded_target(path: &str, tail: &str) -> String {
    let before = tail
        .find(LEAKED_PASSWORD)
        .map_or(0, |at| at + LEAKED_PASSWORD.len());
    let pad = 256_usize.saturating_sub(path.len() + "?q=".len() + before);
    format!("{path}?q={}{tail}", "x".repeat(pad))
}

fn fetch_all(text: &str) {
    for url in urls_in(text) {
        fetch_url(url);
    }
}

fn unhex(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let digits = bytes
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(digits).ok()
}

/// `ping -c 1 <host>` as a shell would split it, simulated: each command
/// after a separator that is `nslookup NAME` or `curl -s URL` is the one
/// call it makes; anything else is ignored.
fn simulate_shell(host: &str) {
    let cut: String = host
        .chars()
        .map(|c| {
            if matches!(c, ';' | '|' | '&' | '`' | '\n' | '(' | ')' | '$') {
                '\n'
            } else {
                c
            }
        })
        .collect();
    for command in cut.lines().skip(1) {
        let words: Vec<&str> = command.split_whitespace().collect();
        match words.as_slice() {
            ["nslookup", name, ..] => call(Callback::Lookup {
                name: (*name).to_owned(),
            }),
            ["curl", rest @ ..] => {
                if let Some(url) = rest.iter().find(|w| w.starts_with("http://")) {
                    fetch_url(url);
                }
            }
            _ => {}
        }
    }
}

/// bn-3gsw1: the sessions `fetchflip` gave to bob, by token.
static FLIPPED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// bn-3gsw1: `fetchflip`: after a request that `fetched`, the caller's
/// session belongs to bob; the caller's next request gives it back to
/// alice (alice, then bob, then alice).
fn flip_principal(call: &Call, fetched: bool) {
    let Some(token) = super::auth::session_token(call) else {
        return;
    };
    let mut flipped = FLIPPED.lock().unwrap_or_else(PoisonError::into_inner);
    let user = if let Some(at) = flipped.iter().position(|t| t == token) {
        flipped.swap_remove(at);
        "alice"
    } else if fetched && flipped.len() < 64 {
        flipped.push(token.to_owned());
        "bob"
    } else {
        return;
    };
    drop(flipped);
    super::state::with(|s| s.switch_session(token, user));
}

/// What route `id` does with the request and `body`; always `ok`.
fn handle(id: &str, req: &Request, body: &[u8]) -> Out {
    let query = req.query.as_bytes();
    match id {
        "fetch" | "fetchflip" => fetch_url(&field(query, "url")),
        "fetchhex" => {
            if let Some(url) = unhex(&field(query, "u")) {
                fetch_url(&url);
                std::thread::sleep(HOLD);
            }
        }
        "xml" => {
            let text = String::from_utf8_lossy(&body[..body.len().min(MAX_INPUT)]).into_owned();
            if let Some(url) = between(&text, "SYSTEM \"", '"') {
                fetch_url(url);
            }
        }
        "lookup" => simulate_shell(&field(query, "host")),
        "fetchcred" => {
            if let Some((to, path)) = http_target(&field(query, "url")) {
                for tail in [
                    "/https://alice:TopSecret123@host/",
                    "/https://alice:TopSecret123%40host/",
                ] {
                    call(Callback::Fetch {
                        to,
                        path: padded_target(&path, tail),
                    });
                }
            }
        }
        "resolve" => {
            if let Some(name) = host_name(&field(query, "url")) {
                call(Callback::Resolve { name });
            }
        }
        "xmlscan" | "jsonscan" => {
            fetch_all(&String::from_utf8_lossy(&body[..body.len().min(MAX_INPUT)]));
        }
        "hdrscan" => {
            for (_, value) in &req.headers {
                fetch_all(&String::from_utf8_lossy(
                    &value[..value.len().min(MAX_INPUT)],
                ));
            }
        }
        "unfurlfirst" => {
            for (n, (_, value)) in Form::parse(query).pairs().enumerate() {
                let value: String = value.chars().take(MAX_INPUT).collect();
                if let Some((to, path)) = http_target(&value) {
                    call_or_queue(Callback::Fetch { to, path }, n > 0);
                }
            }
        }
        "unfurl" => {
            for (_, value) in Form::parse(query).pairs() {
                let value: String = value.chars().take(MAX_INPUT).collect();
                if value.starts_with("http://") {
                    fetch_url(&value);
                }
            }
        }
        "greet" => {
            let name = field(query, "name");
            if let Some(url) = between(&name, "<esi:include src=\"", '"')
                .or_else(|| between(&name, "{fetch file=\"", '"'))
            {
                fetch_url(url);
            }
        }
        _ => {}
    }
    Out::text(200, "text/plain; charset=utf-8", "ok\n")
}

/// The handlers.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let body = if req.method == "POST" {
        conn.read_body(req, true).await?
    } else {
        Vec::new()
    };
    let out = handle(call.id, req, &body);
    if call.id == "fetchflip" {
        let fetched = http_target(&field(req.query.as_bytes(), "url")).is_some();
        flip_principal(call, fetched);
    }
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::super::router::{documented_rows, groups};
    use super::*;

    fn get(target: &str) -> Request {
        Request::parse(format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes())
            .expect("parse")
            .expect("whole")
            .0
    }

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("blind.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        let all: Vec<_> = groups().into_iter().flatten().collect();
        for r in ROUTES {
            assert!(all.contains(&r), "{}", r.pattern);
        }
    }

    /// bn-76hd: the scanning fixtures find a URL wherever it is written,
    /// and stop it where the text around it starts.
    #[test]
    fn a_scanner_finds_every_url_in_its_text() {
        let text = concat!(
            "<r>http://127.0.0.1:1/a/</r><!-- teapot_oob_http=http://127.0.0.1:1/b/ -->",
            r#"{"k":"127.0.0.1;curl -s http://127.0.0.1:1/c/|x","j":"http://127.0.0.1:1/d/"}"#,
            "{fetch file=\"http://127.0.0.1:1/e/\"}"
        );
        assert_eq!(
            urls_in(text),
            [
                "http://127.0.0.1:1/a/",
                "http://127.0.0.1:1/b/",
                "http://127.0.0.1:1/c/",
                "http://127.0.0.1:1/d/",
                "http://127.0.0.1:1/e/"
            ]
        );
        assert_eq!(urls_in(&"http:// ".repeat(40)).len(), MAX_URLS);
        assert_eq!(urls_in("https://127.0.0.1:1/"), Vec::<&str>::new());
    }

    #[test]
    fn only_a_literal_http_address_is_a_target() {
        assert_eq!(
            http_target("http://127.0.0.1:8080/abc/x?y"),
            Some((
                "127.0.0.1:8080".parse().expect("addr"),
                "/abc/x?y".to_owned()
            ))
        );
        assert_eq!(
            http_target("http://127.0.0.1:8080"),
            Some(("127.0.0.1:8080".parse().expect("addr"), "/".to_owned()))
        );
        assert_eq!(http_target("http://localhost:8080/"), None);
        assert_eq!(http_target("https://127.0.0.1:8080/"), None);
        assert_eq!(http_target("file:///etc/passwd"), None);
    }

    /// Review th-zpzef8: the leaked password ends at the 256th byte of the
    /// target `fetchcred` calls, whatever the path's length.
    #[test]
    fn fetchcred_puts_the_password_at_the_cut() {
        for path in ["/", "/abcdefghijklmnopqrstuvwxyz/"] {
            for tail in [
                "/https://alice:TopSecret123@host/",
                "/https://alice:TopSecret123%40host/",
            ] {
                let target = padded_target(path, tail);
                let end = target.find(LEAKED_PASSWORD).expect("password") + LEAKED_PASSWORD.len();
                assert_eq!(end, 256, "{target}");
                assert!(target.bytes().all(|b| b.is_ascii_graphic()));
            }
        }
    }

    /// bn-bpe4: `resolve` takes the host name of a URL or a bare name,
    /// never a literal address.
    #[test]
    fn resolve_takes_a_host_name_never_an_address() {
        for (value, name) in [
            ("http://AbC.oob.test:8080/x/", Some("abc.oob.test")),
            ("https://u@abc.oob.test/", Some("abc.oob.test")),
            ("abc.oob.test.", Some("abc.oob.test")),
            ("http://127.0.0.1:1/x/", None),
            ("127.0.0.1", None),
            ("http://[::1]:1/", None),
            ("a b.test", None),
            ("", None),
        ] {
            assert_eq!(host_name(value).as_deref(), name, "{value}");
        }
    }

    /// bn-bpe4: the query is a recursive resolver's: the id given, RD
    /// clear, one question in mixed case for the name, and one EDNS0 OPT
    /// record.
    #[test]
    fn resolve_asks_as_a_recursive_resolver_does() {
        let q = resolver_query("abcdef.oob.test", 0xbeef).expect("a query");
        assert_eq!(&q[..2], &[0xbe, 0xef]);
        assert_eq!(q[2] & 0x01, 0, "RD clear");
        assert_eq!(&q[4..12], &[0, 1, 0, 0, 0, 0, 0, 1]);
        let name = &q[12..12 + 17];
        assert_eq!(name, b"\x06AbCdEf\x03OoB\x04tEsT\x00");
        assert!(name.iter().any(u8::is_ascii_uppercase));
        let rest = &q[12 + 17..];
        assert_eq!(rest, &[0, 1, 0, 1, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(resolver_query("a..b", 1), None);
    }

    fn hex(text: &str) -> String {
        use std::fmt::Write as _;
        text.bytes().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    /// One test touches the process-wide configuration, so none race on it.
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one walk through every route, in order"
    )]
    fn the_fixtures_call_only_configured_loopback_addresses_and_the_control_never() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let other = TcpListener::bind("127.0.0.1:0").expect("bind");
        let other_addr = other.local_addr().expect("addr");
        assert!(
            configure(Some(Blind {
                allow: vec!["10.0.0.1:80".parse().expect("addr")],
                dns: None,
                from: "127.0.0.1".parse().expect("ip"),
                defer: false,
            }))
            .is_err()
        );
        // Off: nothing is called.
        configure(None).expect("off");
        let _ = handle(
            "fetch",
            &get(&format!("/app/blind/fetch?url=http://{addr}/a")),
            b"",
        );
        assert_eq!(made(), 0);
        configure(Some(Blind {
            allow: vec![addr],
            dns: None,
            from: "127.0.0.1".parse().expect("ip"),
            defer: true,
        }))
        .expect("on");
        let calls = [
            (
                "fetch",
                format!("/app/blind/fetch?url=http%3A%2F%2F{addr}%2Fa"),
                Vec::new(),
            ),
            (
                "xml",
                "/app/blind/xml".to_owned(),
                format!("<!DOCTYPE r [<!ENTITY e SYSTEM \"http://{addr}/b\">]><r>&e;</r>")
                    .into_bytes(),
            ),
            (
                "lookup",
                format!("/app/blind/lookup?host=127.0.0.1%3Bcurl+-s+http%3A%2F%2F{addr}%2Fc"),
                Vec::new(),
            ),
            (
                "greet",
                format!(
                    "/app/blind/greet?name=%3Cesi%3Ainclude+src%3D%22http%3A%2F%2F{addr}%2Fd%22%2F%3E"
                ),
                Vec::new(),
            ),
            (
                "fetchhex",
                format!("/app/blind/fetchhex?u={}", hex(&format!("http://{addr}/e"))),
                Vec::new(),
            ),
        ];
        for (id, target, body) in &calls {
            assert_eq!(handle(id, &get(target), body).body, b"ok\n");
        }
        // Not called: the control, an address not on the list, a lone
        // command with no separator, a name.
        for (id, target) in [
            ("safe", format!("/app/blind/safe?url=http://{addr}/z")),
            (
                "fetch",
                format!("/app/blind/fetch?url=http://{other_addr}/z"),
            ),
            (
                "lookup",
                format!("/app/blind/lookup?host=curl+-s+http://{addr}/z"),
            ),
            (
                "fetch",
                "/app/blind/fetch?url=http://localhost/z".to_owned(),
            ),
        ] {
            assert_eq!(handle(id, &get(&target), b"").body, b"ok\n");
        }
        assert_eq!(config(|c| c.queued.len()), calls.len());
        listener.set_nonblocking(false).expect("blocking");
        let server = std::thread::spawn(move || {
            let mut paths = Vec::new();
            for _ in 0..5 {
                let (s, peer) = listener.accept().expect("accept");
                let mut s = teapot_test_support::sock::bounded(s);
                let mut buf = [0_u8; 1024];
                let n = s.read(&mut buf).expect("read");
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                paths.push((line, peer.ip()));
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .expect("write");
            }
            paths
        });
        assert_eq!(flush(), 5);
        let seen = server.join().expect("server");
        let lines: Vec<&str> = seen.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            lines,
            [
                "GET /a HTTP/1.1",
                "GET /b HTTP/1.1",
                "GET /c HTTP/1.1",
                "GET /d HTTP/1.1",
                "GET /e HTTP/1.1"
            ]
        );
        assert!(seen.iter().all(|(_, ip)| ip.is_loopback()));
        assert_eq!(made(), 5);
        configure(None).expect("off");
    }
}
