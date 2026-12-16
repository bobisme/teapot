//! The API listener (`--api`): HTTPS only, one request per connection
//! (notes/oob-layout.md, section 4).
//!
//! Every request is authenticated before it is routed: one
//! `Authorization: Bearer <secret>` header whose hash matches a client's,
//! compared in constant time with every client's ([`crate::secret`]). Any
//! other request gets the one `401` body, whatever its path, so nothing
//! about routes, labels or ids is told to a caller without a secret.
//!
//! A client sees only the labels it minted. A label of another client, a
//! label that was never minted and a spelling that is no label all get the
//! one `404` body; so do another client's interaction id, an unknown id and
//! a spelling that is no id. Every error body is fixed text: nothing of the
//! request is ever echoed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use asupersync::Cx;
use asupersync::net::TcpListener;
use asupersync::tls::TlsAcceptor;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::http::{Conn, Next, Request};
use crate::label::Label;
use crate::limits::{Bound, Reader};
use crate::server::{Shared, WRITE_TIMEOUT, accept_loop, class_of};
use crate::store::{self, Query, StoreError};
use crate::ulid::Ulid;
use crate::wire;

/// One answer.
struct Answer {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    extra: Vec<(&'static str, String)>,
}

impl Answer {
    fn json<T: serde::Serialize>(status: u16, value: &T) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(value).unwrap_or_default(),
            extra: Vec::new(),
        }
    }

    fn error(status: u16, code: &str, message: &str) -> Self {
        let mut answer = Self::json(
            status,
            &wire::Error {
                error: code.to_owned(),
                message: message.to_owned(),
            },
        );
        if status == 401 {
            answer.extra.push(("WWW-Authenticate", "Bearer".to_owned()));
        }
        answer
    }

    fn unauthorized() -> Self {
        Self::error(401, "unauthorized", "a valid client secret is required")
    }

    fn not_found() -> Self {
        Self::error(404, "not-found", "no such resource")
    }

    fn bad_request(message: &str) -> Self {
        Self::error(400, "bad-request", message)
    }

    /// The store cap refused the write; counted under `store-bytes`.
    fn store_full() -> Self {
        Self::error(
            wire::STORE_FULL_STATUS,
            wire::STORE_FULL,
            "the store is full; nothing was written",
        )
    }

    fn internal() -> Self {
        Self::error(500, "internal", "the server could not complete the request")
    }

    fn to_bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            201 => "Created",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Content Too Large",
            507 => "Insufficient Storage",
            _ => "Internal Server Error",
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        for (name, value) in &self.extra {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

/// The API accept loop.
pub async fn serve(cx: Cx, listener: TcpListener, acceptor: TlsAcceptor, shared: Arc<Shared>) {
    let max = shared.limits.max_api_connections;
    let counted = Arc::clone(&shared);
    accept_loop(
        cx,
        listener,
        max,
        move || counted.reach(Bound::ApiConnections),
        move |cx, stream, peer| {
            let shared = Arc::clone(&shared);
            let acceptor = acceptor.clone();
            async move { connection(&cx, stream, peer, acceptor, shared).await }
        },
    )
    .await;
}

async fn connection(
    cx: &Cx,
    stream: asupersync::net::TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    shared: Arc<Shared>,
) {
    let limits = shared.limits;
    let tls = match asupersync::time::timeout(
        cx.now(),
        limits.handshake_timeout,
        acceptor.accept(stream),
    )
    .await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(_)) => return,
        Err(_) => {
            shared.reach(Bound::ApiHandshake);
            return;
        }
    };
    let mut conn = Conn::new(tls);
    let request = match conn.next(cx, &limits.api).await {
        Next::Request(request) => request,
        Next::Closed => return,
        Next::Idle => {
            shared.reach(Bound::ApiIdleTimeout);
            return;
        }
    };
    // Counted whether or not the request is authenticated.
    if let Some(cut) = request.cut {
        shared.reach(Bound::of_cut(cut, Reader::Api));
    }
    let answer = if !request.head_ended || request.timed_out {
        None
    } else {
        let shared = Arc::clone(&shared);
        Some(
            asupersync::runtime::spawn_blocking::spawn_blocking(move || {
                handle(&shared, &request, peer)
            })
            .await,
        )
    };
    if let Some(answer) = answer {
        shared.sent(conn.send(cx, &answer.to_bytes(), WRITE_TIMEOUT).await);
    }
    shared.closed(conn.close(cx, WRITE_TIMEOUT).await);
}

/// The bearer secret of a request: exactly one `Authorization` header.
fn bearer(request: &Request) -> Option<&[u8]> {
    let mut values = request.headers.get_all(b"authorization");
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, secret) = value.split_at_checked(7)?;
    (scheme.eq_ignore_ascii_case(b"bearer ") && !secret.is_empty()).then_some(secret)
}

fn handle(shared: &Shared, request: &Request, peer: SocketAddr) -> Answer {
    if request.head_truncated {
        return Answer::error(400, "bad-request", "the request head is too long");
    }
    let Some(secret) = bearer(request) else {
        return Answer::unauthorized();
    };
    let store = shared.store();
    let client = match store.authenticate(secret) {
        Ok(Some(client)) => client,
        Ok(None) => return Answer::unauthorized(),
        Err(e) => return failed(shared, &e),
    };
    if request.body_truncated {
        return Answer::error(413, "too-large", "the request body is too long");
    }
    let target = request.target.as_slice();
    let (path, query) = target
        .iter()
        .position(|&b| b == b'?')
        .map_or((target, &[][..]), |at| (&target[..at], &target[at + 1..]));
    let method = request.method.as_slice();
    drop(store);
    match path {
        b"/v1/labels" => match method {
            b"POST" => mint(shared, client, request, peer),
            _ => not_allowed("POST"),
        },
        b"/v1/interactions" => match method {
            b"GET" => list(shared, client, query),
            _ => not_allowed("GET"),
        },
        b"/v1/health" => match method {
            b"GET" => health(shared),
            _ => not_allowed("GET"),
        },
        _ => match raw_id(path) {
            Some(id) if method == b"GET" => raw(shared, client, id),
            Some(_) => not_allowed("GET"),
            None => Answer::not_found(),
        },
    }
}

fn not_allowed(allow: &'static str) -> Answer {
    let mut answer = Answer::error(
        405,
        "method-not-allowed",
        "this resource takes another method",
    );
    answer.extra.push(("Allow", allow.to_owned()));
    answer
}

/// A store error: counted in health's `store.errors`, answered `500`.
fn failed(shared: &Shared, e: &StoreError) -> Answer {
    shared.store_error(e, "an API request failed in the store");
    Answer::internal()
}

/// `/v1/interactions/ID/raw`: the id as given, valid or not (an invalid one
/// is answered like an unknown one).
fn raw_id(path: &[u8]) -> Option<&[u8]> {
    path.strip_prefix(b"/v1/interactions/")?
        .strip_suffix(b"/raw")
}

/// `POST /v1/labels`. bn-9ys7f: the answer gives the time the request's
/// first byte arrived (`request.started`) and the time the answer was made,
/// after the store write: the client narrows its clock bounds by the time
/// between them.
fn mint(shared: &Shared, client: i64, http: &Request, peer: SocketAddr) -> Answer {
    let body = http.body.as_slice();
    let request: wire::MintRequest = if body.iter().all(u8::is_ascii_whitespace) {
        wire::MintRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(_) => return Answer::bad_request("the body is not a mint request"),
        }
    };
    if request
        .purpose
        .as_ref()
        .is_some_and(|p| p.len() > wire::MAX_PURPOSE)
    {
        shared.reach(Bound::ApiPurposeBytes);
        return Answer::bad_request("the purpose is longer than 128 bytes");
    }
    let now = OffsetDateTime::now_utc();
    let minted = shared.store().mint(
        client,
        request.purpose.as_deref(),
        now,
        shared.limits.store_bytes,
    );
    match minted {
        Ok(store::Minted::StoreFull) => Answer::store_full(),
        Ok(store::Minted::Label(label)) => {
            let answered = OffsetDateTime::now_utc();
            let (host, https, dns) = shared.host_urls(label);
            Answer::json(
                201,
                &wire::Minted {
                    label: label.to_string(),
                    purpose: request.purpose,
                    created_at: store::rfc3339(now),
                    urls: wire::CallbackUrls {
                        http: format!("{}/{label}/", shared.public_http),
                        host,
                        https,
                        dns,
                    },
                    // bn-283t: the caller's egress as this server sees it.
                    client_address: Some(peer.ip().to_canonical().to_string()),
                    received_at: Some(store::rfc3339(http.started)),
                    answered_at: Some(store::rfc3339(answered)),
                },
            )
        }
        Err(e) => failed(shared, &e),
    }
}

fn list(shared: &Shared, client: i64, query: &[u8]) -> Answer {
    let mut asked = Query {
        limit: wire::DEFAULT_PAGE,
        ..Query::default()
    };
    let mut label_text = None;
    let mut seen: Vec<String> = Vec::new();
    for (name, value) in url::form_urlencoded::parse(query) {
        if seen.iter().any(|s| *s == name) {
            return Answer::bad_request("a query parameter is given twice");
        }
        seen.push(name.clone().into_owned());
        let time = || OffsetDateTime::parse(&value, &Rfc3339).ok();
        match &*name {
            "label" => label_text = Some(value.into_owned()),
            "since" => match time() {
                Some(t) => asked.since = Some(t),
                None => return Answer::bad_request("since is not an RFC 3339 time"),
            },
            "until" => match time() {
                Some(t) => asked.until = Some(t),
                None => return Answer::bad_request("until is not an RFC 3339 time"),
            },
            "after" => match Ulid::parse(&value) {
                Some(id) => asked.after = Some(id),
                None => return Answer::bad_request("after is not an interaction id"),
            },
            "limit" => match value.parse::<usize>() {
                Ok(n) if (1..=wire::MAX_PAGE).contains(&n) => asked.limit = n,
                _ => {
                    // More than a page holds, however many digits.
                    if !value.is_empty()
                        && value.bytes().all(|b| b.is_ascii_digit())
                        && value.parse::<usize>().map_or(true, |n| n > wire::MAX_PAGE)
                    {
                        shared.reach(Bound::ApiPageSize);
                    }
                    return Answer::bad_request("limit is a number from 1 to 1000");
                }
            },
            _ => return Answer::bad_request("an unknown query parameter"),
        }
    }
    let store = shared.store();
    if let Some(text) = label_text {
        // Not a label, never minted, or another client's: one answer.
        let Some(label) = Label::parse(text.as_bytes()) else {
            return Answer::not_found();
        };
        match store.owns(client, label) {
            Ok(true) => asked.label = Some(label),
            Ok(false) => return Answer::not_found(),
            Err(e) => return failed(shared, &e),
        }
    }
    match store.page(client, &asked) {
        Ok(page) => Answer::json(200, &page),
        Err(e) => failed(shared, &e),
    }
}

fn raw(shared: &Shared, client: i64, id: &[u8]) -> Answer {
    let Some(id) = std::str::from_utf8(id).ok().and_then(Ulid::parse) else {
        return Answer::not_found();
    };
    let found = shared.store().raw(client, id);
    match found {
        Ok(Some((bytes, digest))) => Answer {
            status: 200,
            content_type: "application/octet-stream",
            body: bytes,
            extra: vec![(wire::RAW_SHA256_HEADER, crate::hex(&digest))],
        },
        Ok(None) => Answer::not_found(),
        Err(e) => failed(shared, &e),
    }
}

fn health(shared: &Shared) -> Answer {
    let c = &shared.counters;
    let load = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    let store = shared.store();
    let mut usage = match store.usage(shared.limits.store_bytes) {
        Ok(u) => u,
        Err(e) => return failed(shared, &e),
    };
    let mut persistent = Vec::new();
    for &bound in Bound::ALL {
        if let Some(key) = bound.persistent() {
            match store.counter(key) {
                Ok(n) => persistent.push((bound, n)),
                Err(e) => return failed(shared, &e),
            }
        }
    }
    let sources = store.unmatched_sources();
    drop(store);
    usage.errors = load(&c.store_errors);
    // The delegation check may ask the system resolver (at most once a
    // minute, within its budget); never with the store locked.
    let dns = dns_health(shared);
    let bound = shared.bound.load(Ordering::Acquire);
    Answer::json(
        200,
        &wire::Health {
            server_time: store::rfc3339(OffsetDateTime::now_utc()),
            started_at: store::rfc3339(shared.started_at),
            listeners: listeners(shared, bound),
            public_http: shared.public_http.clone(),
            warnings: shared.warnings.clone(),
            store: usage,
            limits: limits(shared, &persistent),
            unmatched: wire::Unmatched {
                requests: load(&c.unmatched),
                sources,
                unverified: load(&c.unmatched_unverified),
            },
            dns,
        },
    )
}

/// Every bound of the listeners that run, from the one table
/// ([`crate::limits`]); `persistent` holds the store's own counts.
fn limits(shared: &Shared, persistent: &[(Bound, u64)]) -> Vec<wire::Limit> {
    let https = shared.domain.as_ref().is_some_and(|d| d.https.is_some());
    let dns = shared.dns().map(|d| d.limits);
    let dns_limits = dns.unwrap_or_default();
    Bound::ALL
        .iter()
        .filter(|b| b.active(https, dns.is_some()))
        .map(|&b| wire::Limit {
            name: b.name().to_owned(),
            value: b.value(&shared.limits, &dns_limits),
            reached: persistent
                .iter()
                .find(|(p, _)| *p == b)
                .map_or_else(|| shared.reached.get(b), |&(_, n)| n),
        })
        .collect()
}

/// Every bound listener: `http`, `api`, and `https` and `dns` when they run.
fn listeners(shared: &Shared, bound: bool) -> Vec<wire::Listener> {
    let listener = |role: &str, addr: SocketAddr| wire::Listener {
        role: role.to_owned(),
        addr: addr.to_string(),
        class: class_of(addr).as_str().to_owned(),
        bound,
    };
    let mut all = vec![listener("http", shared.http), listener("api", shared.api)];
    if let Some(domain) = &shared.domain {
        if let Some((addr, _)) = domain.https {
            all.push(listener("https", addr));
        }
        if let Some(dns) = &domain.dns {
            all.push(listener("dns", dns.addr));
        }
    }
    all
}

/// The `dns` section of health (bn-bze7).
fn dns_health(shared: &Shared) -> Option<wire::DnsHealth> {
    let domain = shared.domain.as_ref()?;
    let load = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    let mut health = wire::DnsHealth {
        domain: domain.name.presentation(),
        addr: None,
        class: None,
        ns: Vec::new(),
        public_ip: Vec::new(),
        queries: wire::DnsQueries {
            answered: 0,
            refused: 0,
            malformed: 0,
            truncated: 0,
            udp_bytes_in: 0,
            udp_bytes_out: 0,
        },
        delegation: None,
    };
    let Some(dns) = &domain.dns else {
        return Some(health);
    };
    let c = &dns.counters;
    health.addr = Some(dns.addr.to_string());
    health.class = Some(class_of(dns.addr).as_str().to_owned());
    health.ns = dns
        .zone
        .ns()
        .iter()
        .map(crate::dns::Name::presentation)
        .collect();
    health.public_ip = dns.public_ip.iter().map(ToString::to_string).collect();
    health.queries = wire::DnsQueries {
        answered: load(&c.answered),
        refused: load(&c.refused),
        malformed: load(&c.malformed),
        truncated: load(&c.truncated),
        udp_bytes_in: load(&c.udp_bytes_in),
        udp_bytes_out: load(&c.udp_bytes_out),
    };
    health.delegation = dns.delegations.current();
    Some(health)
}
