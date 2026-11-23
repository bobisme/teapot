//! Loopback-only M6 spike for a `wreq` backend isolated on a private Tokio thread.
//!
//! The public boundary intentionally contains only standard-library types. Tokio and
//! every `wreq` type stay below the worker thread entry point.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use futures_util::StreamExt;

const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;
const MAX_REQUEST_DURATION: Duration = Duration::from_secs(10);
static NEXT_GATE_ID: AtomicU64 = AtomicU64::new(1);

/// A browser family/version chosen to agree with a client User-Agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserProfile {
    Chrome149,
    Edge148,
    Firefox151,
    Opera131,
    Safari26_4,
    SafariIos26_2,
}

/// A generation-bound authorization lease carried to the worker's dial boundary.
#[derive(Clone, Debug)]
pub struct Authorization {
    valid_until: Instant,
    generation: u64,
    gate_id: u64,
    decision_id: u64,
    approved: RequestScope,
    claimed: Arc<AtomicBool>,
}

/// Gate-owned authorization state, kept separate from backend capacity.
#[derive(Clone, Debug)]
pub struct AuthorizationGate {
    gate_id: u64,
    generation: Arc<AtomicU64>,
    next_decision: Arc<AtomicU64>,
}

impl AuthorizationGate {
    pub fn new() -> Self {
        Self {
            gate_id: NEXT_GATE_ID.fetch_add(1, Ordering::SeqCst),
            generation: Arc::new(AtomicU64::new(0)),
            next_decision: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn authorize_for(
        &self,
        valid_for: Duration,
        approved: &RequestScope,
    ) -> Result<Authorization, String> {
        validate_request_scope(approved)?;
        profile_for_user_agent(&approved.user_agent)?;
        let valid_until = Instant::now()
            .checked_add(valid_for)
            .ok_or_else(|| "authorization deadline overflow".to_owned())?;
        Ok(Authorization {
            valid_until,
            generation: self.generation.load(Ordering::SeqCst),
            gate_id: self.gate_id,
            decision_id: self.next_decision.fetch_add(1, Ordering::SeqCst),
            approved: approved.clone(),
            claimed: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn revoke(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }
}

impl Default for AuthorizationGate {
    fn default() -> Self {
        Self::new()
    }
}

/// Select a current profile without silently presenting a different browser family.
pub fn profile_for_user_agent(user_agent: &str) -> Result<BrowserProfile, String> {
    if user_agent.contains("Firefox/") {
        Ok(BrowserProfile::Firefox151)
    } else if user_agent.contains("Edg/") {
        Ok(BrowserProfile::Edge148)
    } else if user_agent.contains("OPR/") {
        Ok(BrowserProfile::Opera131)
    } else if user_agent.contains("CriOS/") || user_agent.contains("Chrome/") {
        Ok(BrowserProfile::Chrome149)
    } else if user_agent.contains("Safari/") && user_agent.contains("Version/") {
        if user_agent.contains("iPhone") || user_agent.contains("iPad") {
            Ok(BrowserProfile::SafariIos26_2)
        } else {
            Ok(BrowserProfile::Safari26_4)
        }
    } else {
        Err("unsupported User-Agent: no matching wreq browser family".to_owned())
    }
}

/// The complete, ordered request and TLS policy approved by an authorization gate.
/// The HTTP method is structurally fixed to GET by this spike's send implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestScope {
    pub scheme: String,
    pub tls_server_name: String,
    pub checked_addr: SocketAddr,
    pub host_header: String,
    pub path_and_query: String,
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
    /// Loopback test support only. Production must leave certificate verification on.
    pub accept_invalid_loopback_cert: bool,
}

/// One request handed across the standard-library channel boundary.
#[derive(Clone, Debug)]
pub struct Request {
    pub authorization: Authorization,
    pub scope: RequestScope,
}

/// A response containing only standard-library values.
#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    pub resolver_calls: usize,
    pub worker_thread: String,
}

enum Command {
    Send(Box<Request>, mpsc::SyncSender<Result<Response, String>>),
    Shutdown,
}

/// Synchronous facade over a `wreq` client owned by one private Tokio thread.
pub struct ImpersonateClient {
    tx: mpsc::SyncSender<Command>,
    gate_id: u64,
    generation: Arc<AtomicU64>,
    busy: AtomicBool,
    worker: Option<thread::JoinHandle<()>>,
}

/// Exclusive backend capacity acquired before the final authorization/spend.
pub struct SendPermit<'a> {
    client: &'a ImpersonateClient,
}

impl ImpersonateClient {
    pub fn spawn(gate: AuthorizationGate) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel(0);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let gate_id = gate.gate_id;
        let generation = gate.generation;
        let worker_generation = generation.clone();
        let worker = thread::Builder::new()
            .name("teapot-impersonate-tokio".to_owned())
            .spawn(move || worker_main(rx, ready_tx, worker_generation, gate_id))
            .map_err(|error| format!("spawn impersonate worker: {error}"))?;

        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|error| format!("start impersonate worker: {error}"))??;
        Ok(Self {
            tx,
            gate_id,
            generation,
            busy: AtomicBool::new(false),
            worker: Some(worker),
        })
    }

    pub fn try_reserve(&self) -> Result<SendPermit<'_>, String> {
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                "impersonate backend busy; re-enter the gate before retrying".to_owned()
            })?;
        Ok(SendPermit { client: self })
    }

    fn send_admitted(&self, request: Request) -> Result<Response, String> {
        validate_authorization(&request, &self.generation, self.gate_id, true)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(Command::Send(Box::new(request), reply_tx))
            .map_err(|error| format!("impersonate worker stopped: {error}"))?;
        reply_rx
            .recv()
            .map_err(|error| format!("impersonate worker dropped reply: {error}"))?
    }
}

impl SendPermit<'_> {
    pub fn send(self, request: Request) -> Result<Response, String> {
        self.client.send_admitted(request)
    }
}

impl Drop for SendPermit<'_> {
    fn drop(&mut self) {
        self.client.busy.store(false, Ordering::Release);
    }
}

impl Drop for ImpersonateClient {
    fn drop(&mut self) {
        let _ = self.tx.send(Command::Shutdown);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn worker_main(
    rx: mpsc::Receiver<Command>,
    ready_tx: mpsc::SyncSender<Result<(), String>>,
    generation: Arc<AtomicU64>,
    gate_id: u64,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("build private Tokio runtime: {error}"));
    let Ok(runtime) = runtime else {
        let _ = ready_tx.send(runtime.map(|_| ()));
        return;
    };
    let _ = ready_tx.send(Ok(()));

    while let Ok(command) = rx.recv() {
        match command {
            Command::Send(request, reply) => {
                let result = runtime.block_on(send_one(*request, generation.clone(), gate_id));
                let _ = reply.send(result);
            }
            Command::Shutdown => break,
        }
    }
}

#[derive(Clone)]
struct CheckedResolver {
    expected_name: String,
    checked_addr: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl wreq::dns::Resolve for CheckedResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if name.as_str() == self.expected_name {
            let addrs: wreq::dns::Addrs = Box::new(std::iter::once(self.checked_addr));
            Box::pin(std::future::ready(Ok(addrs)))
        } else {
            let error = io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refused resolver fallback for {name}; only {} is checked",
                    self.expected_name
                ),
            );
            Box::pin(std::future::ready(Err(Box::new(error).into())))
        }
    }
}

async fn send_one(
    request: Request,
    generation: Arc<AtomicU64>,
    gate_id: u64,
) -> Result<Response, String> {
    send_one_with_options(request, MAX_REQUEST_DURATION, generation, gate_id, false).await
}

async fn send_one_with_options(
    request: Request,
    max_duration: Duration,
    generation: Arc<AtomicU64>,
    gate_id: u64,
    claim: bool,
) -> Result<Response, String> {
    validate_authorization(&request, &generation, gate_id, claim)?;
    let now = Instant::now();
    let configured_deadline = now
        .checked_add(max_duration)
        .ok_or_else(|| "request deadline overflow".to_owned())?;
    let absolute_deadline = request.authorization.valid_until.min(configured_deadline);
    let approved_generation = request.authorization.generation;
    tokio::select! {
        result = send_one_inner(request, generation.clone(), gate_id) => result,
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(absolute_deadline)) => {
            Err("request exceeded its single absolute authorization deadline".to_owned())
        }
        _ = watch_revocation(generation, approved_generation) => {
            Err("request authorization was revoked during execution".to_owned())
        }
    }
}

async fn watch_revocation(generation: Arc<AtomicU64>, approved_generation: u64) {
    loop {
        if generation.load(Ordering::SeqCst) != approved_generation {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn send_one_inner(
    request: Request,
    generation: Arc<AtomicU64>,
    gate_id: u64,
) -> Result<Response, String> {
    validate_request_scope(&request.scope)?;
    validate_authorization(&request, &generation, gate_id, false)?;
    let profile = profile_for_user_agent(&request.scope.user_agent)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = CheckedResolver {
        expected_name: request.scope.tls_server_name.clone(),
        checked_addr: request.scope.checked_addr,
        calls: calls.clone(),
    };

    let client = wreq::Client::builder()
        .emulation(wreq_profile(profile))
        // wreq 6.0.0-rc.31 cannot decouple HTTP/2 :authority from the URI
        // authority used for TLS SNI. Restrict the spike to HTTP/1 so the one
        // approved Host field is the only application routing authority.
        .http1_only()
        .dns_resolver(resolver)
        .no_proxy()
        .retry(wreq::retry::Policy::never())
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .redirect(wreq::redirect::Policy::none())
        .tls_cert_verification(!request.scope.accept_invalid_loopback_cert)
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|error| format!("build wreq client: {error}"))?;

    // Pass the exact URI validated before authorization. Passing a String lets
    // wreq fall back to url::Url and silently rewrite invalid raw paths.
    let url = checked_wire_uri(&request.scope)?;

    let mut order = wreq::header::OrigHeaderMap::new();
    let mut builder = client
        .get(url)
        .default_headers(false)
        .header("Host", request.scope.host_header.as_str())
        .header("User-Agent", request.scope.user_agent.as_str());
    order.insert("Host");
    for (name, value) in &request.scope.headers {
        let parsed_name = wreq::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("invalid header name {name:?}: {error}"))?;
        let parsed_value = wreq::header::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|error| format!("invalid value for header {name:?}: {error}"))?;
        order.insert(name.clone());
        builder = builder.header(parsed_name, parsed_value);
    }
    order.insert("User-Agent");

    let response = builder
        .orig_headers(order)
        .send()
        .await
        .map_err(|error| format!("send wreq request: {error}"))?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| format!("read wreq response: {error}"))?;
        let new_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| "response body length overflow".to_owned())?;
        if new_len > MAX_RESPONSE_BODY_BYTES {
            return Err(format!(
                "response body exceeded {MAX_RESPONSE_BODY_BYTES} encoded bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(Response {
        status,
        body,
        resolver_calls: calls.load(Ordering::SeqCst),
        worker_thread: thread::current().name().unwrap_or("unnamed").to_owned(),
    })
}

fn validate_authorization(
    request: &Request,
    generation: &AtomicU64,
    gate_id: u64,
    claim: bool,
) -> Result<(), String> {
    let authorization = &request.authorization;
    if authorization.gate_id != gate_id {
        return Err("request authorization belongs to a different gate".to_owned());
    }
    if generation.load(Ordering::SeqCst) != authorization.generation {
        return Err("request authorization generation is stale or revoked".to_owned());
    }
    if Instant::now() >= authorization.valid_until {
        return Err("request authorization deadline has expired".to_owned());
    }
    if authorization.approved != request.scope {
        return Err(format!(
            "request scope does not match authorization decision {}",
            authorization.decision_id
        ));
    }
    if claim
        && authorization
            .claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return Err(format!(
            "authorization decision {} was already used",
            authorization.decision_id
        ));
    }
    Ok(())
}

fn validate_request_scope(request: &RequestScope) -> Result<(), String> {
    if !matches!(request.scheme.as_str(), "http" | "https") {
        return Err("scheme must be http or https".to_owned());
    }
    if request.checked_addr.port() == 0 {
        return Err("checked address must have a non-zero port".to_owned());
    }
    validate_dns_name(&request.tls_server_name)?;
    checked_wire_uri(request)?;
    if request.accept_invalid_loopback_cert && !request.checked_addr.ip().is_loopback() {
        return Err(
            "invalid certificates may be accepted only for loopback spike tests".to_owned(),
        );
    }
    validate_host_header(&request.host_header)?;
    wreq::header::HeaderValue::from_str(&request.user_agent)
        .map_err(|error| format!("invalid User-Agent header: {error}"))?;
    for (name, value) in &request.headers {
        wreq::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("invalid header name {name:?}: {error}"))?;
        if [
            "host",
            "user-agent",
            "connection",
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "content-length",
            "trailer",
            "upgrade",
            "te",
            "proxy-authorization",
            "proxy-authenticate",
        ]
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            return Err(format!(
                "header {name:?} is reserved by the checked impersonate boundary"
            ));
        }
        wreq::header::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|error| format!("invalid value for header {name:?}: {error}"))?;
    }
    Ok(())
}

/// Parse the complete absolute request URI with the exact parser wreq accepts
/// without its `url::Url` fallback, and reject any textual reinterpretation.
fn checked_wire_uri(request: &RequestScope) -> Result<wreq::Uri, String> {
    if !request.path_and_query.starts_with('/') {
        return Err("path and query must start with '/'".to_owned());
    }
    if request.path_and_query.contains('#') {
        return Err("path and query must not contain a URI fragment".to_owned());
    }
    if request.path_and_query.contains('\\') {
        return Err("path and query must not contain a backslash".to_owned());
    }

    let exact = format!(
        "{}://{}:{}{}",
        request.scheme,
        request.tls_server_name,
        request.checked_addr.port(),
        request.path_and_query
    );
    let uri = wreq::Uri::try_from(exact.as_str())
        .map_err(|error| format!("path and query is not an exact HTTP wire target: {error}"))?;
    if uri.to_string() != exact {
        return Err("path and query is not already in its exact HTTP wire form".to_owned());
    }
    Ok(uri)
}

fn validate_host_header(host: &str) -> Result<(), String> {
    if host.is_empty()
        || !host.is_ascii()
        || host
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || host.contains(['@', '%', '/', '\\', '?', '#'])
    {
        return Err("Host must be an unambiguous RFC Host-field authority".to_owned());
    }

    if let Some(bracketed) = host.strip_prefix('[') {
        let (literal, remainder) = bracketed
            .split_once(']')
            .ok_or_else(|| "Host has an unterminated IP literal".to_owned())?;
        literal
            .parse::<Ipv6Addr>()
            .map_err(|_| "Host bracketed literal must be IPv6".to_owned())?;
        match remainder {
            "" => return Ok(()),
            suffix if suffix.starts_with(':') => validate_host_port(&suffix[1..])?,
            _ => return Err("Host has bytes after its bracketed literal".to_owned()),
        }
        return Ok(());
    }

    if host.contains(['[', ']']) {
        return Err("Host contains malformed IP-literal brackets".to_owned());
    }

    let host_name = match host.rsplit_once(':') {
        Some((name, port)) => {
            if name.contains(':') {
                return Err("Host IPv6 literals must be bracketed".to_owned());
            }
            validate_host_port(port)?;
            name
        }
        None => host,
    };
    if host_name.is_empty() {
        return Err("Host name must not be empty".to_owned());
    }
    if let Ok(ipv4) = host_name.parse::<Ipv4Addr>() {
        if ipv4.to_string() != host_name {
            return Err("Host IPv4 literal must be canonical".to_owned());
        }
        return Ok(());
    }
    validate_dns_name(host_name).map_err(|_| "Host name must be one canonical DNS name".to_owned())
}

fn validate_host_port(port: &str) -> Result<(), String> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("Host port must be a non-empty decimal number".to_owned());
    }
    port.parse::<u16>()
        .map(|_| ())
        .map_err(|_| "Host port must fit in u16".to_owned())
}

fn validate_dns_name(name: &str) -> Result<(), String> {
    validate_dns_labels(name)?;
    let is_canonical_domain =
        matches!(url::Host::parse(name), Ok(url::Host::Domain(domain)) if domain == name);
    if !is_canonical_domain {
        return Err(
            "DNS name must not be an IP literal or alternate numeric IP spelling".to_owned(),
        );
    }
    Ok(())
}

fn validate_dns_labels(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 253 {
        return Err("DNS name must contain 1 to 253 ASCII bytes".to_owned());
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err("DNS name must not contain an empty label".to_owned());
        }
        if label.len() > 63 {
            return Err("DNS labels must not exceed 63 bytes".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS labels must not start or end with '-'".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(
                "DNS labels must contain only lowercase ASCII letters, digits, and '-'".to_owned(),
            );
        }
    }
    Ok(())
}

fn wreq_profile(profile: BrowserProfile) -> wreq_util::Profile {
    match profile {
        BrowserProfile::Chrome149 => wreq_util::Profile::Chrome149,
        BrowserProfile::Edge148 => wreq_util::Profile::Edge148,
        BrowserProfile::Firefox151 => wreq_util::Profile::Firefox151,
        BrowserProfile::Opera131 => wreq_util::Profile::Opera131,
        BrowserProfile::Safari26_4 => wreq_util::Profile::Safari26_4,
        BrowserProfile::SafariIos26_2 => wreq_util::Profile::SafariIos26_2,
    }
}

/// Every profile compiled into the pinned `wreq-util` release candidate.
pub fn available_profiles() -> Vec<String> {
    wreq_util::Profile::VARIANTS
        .iter()
        .map(|profile| format!("{profile:?}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
    };

    use flate2::{Compression, write::GzEncoder};

    use super::*;

    const FIREFOX_UA: &str =
        "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";

    fn test_client() -> (AuthorizationGate, ImpersonateClient) {
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone()).expect("start worker");
        (gate, client)
    }

    fn send(client: &ImpersonateClient, request: Request) -> Result<Response, String> {
        client.try_reserve()?.send(request)
    }

    fn authorization(gate: &AuthorizationGate, scope: &RequestScope) -> Authorization {
        gate.authorize_for(Duration::from_secs(30), scope)
            .expect("authorize request")
    }

    fn request(gate: &AuthorizationGate, scope: RequestScope) -> Request {
        Request {
            authorization: authorization(gate, &scope),
            scope,
        }
    }

    fn ordinary_scope(address: SocketAddr) -> RequestScope {
        RequestScope {
            scheme: "http".to_owned(),
            tls_server_name: "does-not-exist.invalid".to_owned(),
            checked_addr: address,
            host_header: "host-is-separate.example".to_owned(),
            path_and_query: "/".to_owned(),
            user_agent: FIREFOX_UA.to_owned(),
            headers: Vec::new(),
            accept_invalid_loopback_cert: false,
        }
    }

    fn ordinary_request(gate: &AuthorizationGate, address: SocketAddr) -> Request {
        request(gate, ordinary_scope(address))
    }

    fn serve_one_response(wire_response: Vec<u8>) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read request");
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..count]);
            }
            let _ = stream.write_all(&wire_response);
        });
        (address, server)
    }

    #[test]
    fn selects_profile_from_user_agent_family() {
        assert_eq!(
            profile_for_user_agent(FIREFOX_UA),
            Ok(BrowserProfile::Firefox151)
        );
        assert!(profile_for_user_agent("curl/9").is_err());
    }

    #[test]
    fn pinned_http_dial_preserves_header_order_and_case() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("listener address");
        let (capture_tx, capture_rx) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let (mut stream, peer) = listener.accept().expect("accept client");
            assert!(peer.ip().is_loopback());
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                let count = stream.read(&mut chunk).expect("read request");
                if count == 0 {
                    break;
                }
                bytes.extend_from_slice(&chunk[..count]);
                if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("write response");
            capture_tx.send(bytes).expect("return capture");
        });

        let (gate, client) = test_client();
        let response = send(
            &client,
            request(
                &gate,
                RequestScope {
                    scheme: "http".to_owned(),
                    tls_server_name: "does-not-exist.invalid".to_owned(),
                    checked_addr: address,
                    host_header: "host-is-separate.example:8443".to_owned(),
                    path_and_query: "/order".to_owned(),
                    user_agent: FIREFOX_UA.to_owned(),
                    headers: vec![
                        ("X-Zed".to_owned(), "one".to_owned()),
                        ("x-Second".to_owned(), "two".to_owned()),
                    ],
                    accept_invalid_loopback_cert: false,
                },
            ),
        )
        .expect("send request");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        assert_eq!(response.resolver_calls, 1);
        assert_eq!(response.worker_thread, "teapot-impersonate-tokio");

        let capture = String::from_utf8(capture_rx.recv().expect("captured request"))
            .expect("HTTP request is ASCII");
        let host = capture
            .find("Host: host-is-separate.example:8443")
            .expect("Host case");
        let first = capture.find("X-Zed: one").expect("first header case");
        let second = capture.find("x-Second: two").expect("second header case");
        let ua = capture.find("User-Agent:").expect("User-Agent case");
        assert!(host < first && first < second && second < ua, "{capture}");
        assert_eq!(capture.matches("\r\nHost: ").count(), 1, "{capture}");
        server.join().expect("server thread");
    }

    #[test]
    fn authorized_http1_target_is_the_exact_emitted_target() {
        let (gate, client) = test_client();
        for path_and_query in [
            "/",
            "/?query=one%20two",
            "/literal/../dot-segment",
            "/encoded/%2e%2e/dot-segment?keep=%2F",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let address = listener.local_addr().expect("listener address");
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept request");
                let mut bytes = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = stream.read(&mut chunk).expect("read request");
                    bytes.extend_from_slice(&chunk[..count]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .expect("write response");
                String::from_utf8(bytes)
                    .expect("HTTP request is ASCII")
                    .lines()
                    .next()
                    .expect("request line")
                    .to_owned()
            });

            let mut scope = ordinary_scope(address);
            scope.path_and_query = path_and_query.to_owned();
            let response = send(&client, request(&gate, scope)).expect("send exact target");
            assert_eq!(response.body, b"ok");
            assert_eq!(
                server.join().expect("server thread"),
                format!("GET {path_and_query} HTTP/1.1")
            );
        }
    }

    #[test]
    fn non_exact_or_ambiguous_targets_are_refused_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();

        for path_and_query in [
            "/allowed path/../admin",
            "/allowed\u{0001}/../admin",
            "/allowed/../admin#fragment",
            "/allowed\\../admin",
            "",
            "?query-only",
        ] {
            let mut scope = ordinary_scope(address);
            scope.path_and_query = path_and_query.to_owned();
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("ambiguous target must not be authorized");
            assert!(
                error.contains("wire target")
                    || error.contains("fragment")
                    || error.contains("backslash")
                    || error.contains("must start"),
                "{path_and_query:?}: {error}"
            );
        }

        assert_eq!(
            listener
                .accept()
                .expect_err("refused targets must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn malformed_header_is_refused_before_connect() {
        let gate = AuthorizationGate::new();
        let address = "127.0.0.1:9".parse().expect("literal address");
        let scope = RequestScope {
            scheme: "http".to_owned(),
            tls_server_name: "bad.invalid".to_owned(),
            checked_addr: address,
            host_header: "example.test".to_owned(),
            path_and_query: "/".to_owned(),
            user_agent: FIREFOX_UA.to_owned(),
            headers: vec![("X-Bad".to_owned(), "one\r\ntwo".to_owned())],
            accept_invalid_loopback_cert: false,
        };
        let error = gate
            .authorize_for(Duration::from_secs(30), &scope)
            .expect_err("newline-bearing header must not be authorized");
        assert!(error.contains("invalid value"), "{error}");
    }

    #[test]
    fn reserved_wire_headers_are_refused_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();

        for name in [
            "hOsT",
            "USER-agent",
            "Connection",
            "Proxy-Connection",
            "Keep-Alive",
            "Transfer-Encoding",
            "content-length",
            "Trailer",
            "Upgrade",
            "TE",
            "Proxy-Authorization",
            "Proxy-Authenticate",
        ] {
            let scope = RequestScope {
                scheme: "http".to_owned(),
                tls_server_name: "reserved.invalid".to_owned(),
                checked_addr: address,
                host_header: "approved.example".to_owned(),
                path_and_query: "/".to_owned(),
                user_agent: FIREFOX_UA.to_owned(),
                headers: vec![(name.to_owned(), "unchecked".to_owned())],
                accept_invalid_loopback_cert: false,
            };
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("reserved header must not be authorized");
            assert!(error.contains("is reserved"), "{name}: {error}");
        }

        let error = listener.accept().expect_err("no request may connect");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn host_field_authority_is_strictly_validated_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();

        let label_63 = "a".repeat(63);
        let max_name = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(61));
        let valid_hosts = vec![
            "example.test".to_owned(),
            "example.test:443".to_owned(),
            "127.0.0.1:80".to_owned(),
            "[::1]".to_owned(),
            "[::1]:443".to_owned(),
            format!("{label_63}.test"),
            max_name,
        ];
        for host in &valid_hosts {
            let mut scope = ordinary_scope(address);
            scope.host_header = host.clone();
            gate.authorize_for(Duration::from_secs(30), &scope)
                .unwrap_or_else(|error| panic!("valid Host {host:?}: {error}"));
        }

        let invalid_hosts = vec![
            "".to_owned(),
            ":80".to_owned(),
            "user@example.test".to_owned(),
            "user%40example.test".to_owned(),
            "a%2f:b%2f@example.test".to_owned(),
            "example.test:".to_owned(),
            "example.test:not-a-port".to_owned(),
            "example.test:65536".to_owned(),
            "example.test:80:90".to_owned(),
            "[::1".to_owned(),
            "::1".to_owned(),
            "[]".to_owned(),
            "[not-ip]".to_owned(),
            "[::1]junk".to_owned(),
            "[::1]:".to_owned(),
            "[::1]:not-a-port".to_owned(),
            "[::1]:65536".to_owned(),
            ".org".to_owned(),
            ".".to_owned(),
            "..".to_owned(),
            "example..test".to_owned(),
            "example.test.".to_owned(),
            "-leading.example".to_owned(),
            "trailing-.example".to_owned(),
            "under_score.example".to_owned(),
            "Uppercase.example".to_owned(),
            format!("{}.test", "a".repeat(64)),
            format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(62)),
        ];
        for host in &invalid_hosts {
            let mut scope = ordinary_scope(address);
            scope.host_header = host.clone();
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("ambiguous Host must not be authorized");
            assert!(error.starts_with("Host"), "{host:?}: {error}");
        }

        assert_eq!(
            listener
                .accept()
                .expect_err("invalid Host values must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn busy_backend_refuses_a_second_request_instead_of_queueing_it() {
        let first_listener = TcpListener::bind("127.0.0.1:0").expect("bind first listener");
        let first_address = first_listener.local_addr().expect("first address");
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let (mut stream, _) = first_listener.accept().expect("accept first request");
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read first request");
                bytes.extend_from_slice(&chunk[..count]);
            }
            started_tx.send(()).expect("signal first request");
            release_rx.recv().expect("release first request");
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let gate = AuthorizationGate::new();
        let client = Arc::new(ImpersonateClient::spawn(gate.clone()).expect("start worker"));
        let first_client = client.clone();
        let first_gate = gate.clone();
        let first = thread::spawn(move || {
            let permit = first_client.try_reserve()?;
            let request = ordinary_request(&first_gate, first_address);
            permit.send(request)
        });
        started_rx.recv().expect("first request started");

        let second_listener = TcpListener::bind("127.0.0.1:0").expect("bind second listener");
        second_listener
            .set_nonblocking(true)
            .expect("make second listener nonblocking");
        let error = match client.try_reserve() {
            Err(error) => error,
            Ok(_) => panic!("busy backend must not reserve a second request"),
        };
        assert!(error.contains("backend busy"), "{error}");
        assert_eq!(
            second_listener
                .accept()
                .expect_err("second request must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );

        release_tx.send(()).expect("release server");
        assert_eq!(
            first.join().expect("join first caller").unwrap().body,
            b"ok"
        );
        server.join().expect("join first server");
    }

    #[test]
    fn expired_and_revoked_authorizations_are_refused_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone()).expect("start worker");

        let mut expired = ordinary_request(&gate, address);
        expired.authorization.valid_until = Instant::now() - Duration::from_millis(1);
        let error = send(&client, expired).expect_err("expired lease must fail");
        assert!(error.contains("expired"), "{error}");

        let revoked = ordinary_request(&gate, address);
        gate.revoke();
        let error = send(&client, revoked).expect_err("revoked lease must fail");
        assert!(error.contains("stale or revoked"), "{error}");
        assert_eq!(
            listener
                .accept()
                .expect_err("no request may connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn authorization_is_gate_bound_to_full_request_scope_and_single_use() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
        let (approved_address, server) = serve_one_response(response);
        let alternate = TcpListener::bind("127.0.0.1:0").expect("bind alternate listener");
        alternate
            .set_nonblocking(true)
            .expect("make alternate listener nonblocking");
        let alternate_address = alternate.local_addr().expect("alternate address");

        let (gate, client) = test_client();
        let mut approved = ordinary_request(&gate, approved_address);
        approved.scope.headers = vec![
            ("X-First".to_owned(), "one".to_owned()),
            ("X-Second".to_owned(), "two".to_owned()),
        ];
        approved.authorization = authorization(&gate, &approved.scope);

        let foreign_gate = AuthorizationGate::new();
        let mut foreign = approved.clone();
        foreign.authorization = authorization(&foreign_gate, &approved.scope);
        let error = send(&client, foreign).expect_err("foreign gate must fail");
        assert!(error.contains("different gate"), "{error}");

        let mut changed_address = approved.clone();
        changed_address.scope.checked_addr = alternate_address;
        let error = send(&client, changed_address).expect_err("changed address must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_scheme = approved.clone();
        changed_scheme.scope.scheme = "https".to_owned();
        let error = send(&client, changed_scheme).expect_err("changed scheme must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_tls_name = approved.clone();
        changed_tls_name.scope.tls_server_name = "other.invalid".to_owned();
        let error = send(&client, changed_tls_name).expect_err("changed TLS name must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_host = approved.clone();
        changed_host.scope.host_header = "other.example".to_owned();
        let error = send(&client, changed_host).expect_err("changed Host must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_path = approved.clone();
        changed_path.scope.path_and_query = "/different?scope=yes".to_owned();
        let error = send(&client, changed_path).expect_err("changed path/query must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_user_agent = approved.clone();
        changed_user_agent.scope.user_agent = "Mozilla/5.0 Chrome/149.0".to_owned();
        let error = send(&client, changed_user_agent).expect_err("changed User-Agent must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_header_value = approved.clone();
        changed_header_value.scope.headers[0].1 = "changed".to_owned();
        let error = send(&client, changed_header_value).expect_err("changed header must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_header_name = approved.clone();
        changed_header_name.scope.headers[0].0 = "x-first".to_owned();
        let error = send(&client, changed_header_name).expect_err("changed header name must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_header_order = approved.clone();
        changed_header_order.scope.headers.swap(0, 1);
        let error = send(&client, changed_header_order).expect_err("reordered headers must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_tls_verification = approved.clone();
        changed_tls_verification.scope.accept_invalid_loopback_cert = true;
        let error = send(&client, changed_tls_verification)
            .expect_err("changed TLS verification mode must fail");
        assert!(error.contains("scope does not match"), "{error}");

        assert_eq!(send(&client, approved.clone()).unwrap().body, b"ok");
        server.join().expect("join approved server");
        let error = send(&client, approved).expect_err("authorization replay must fail");
        assert!(error.contains("already used"), "{error}");
        assert_eq!(
            alternate
                .accept()
                .expect_err("alternate target must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn revocation_watch_cancels_an_in_flight_request() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read request");
                bytes.extend_from_slice(&chunk[..count]);
            }
            started_tx.send(()).expect("signal request");
            release_rx.recv().expect("release server");
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let gate = AuthorizationGate::new();
        let client = Arc::new(ImpersonateClient::spawn(gate.clone()).expect("start worker"));
        let caller = client.clone();
        let caller_gate = gate.clone();
        let pending = thread::spawn(move || {
            let permit = caller.try_reserve()?;
            let request = ordinary_request(&caller_gate, address);
            permit.send(request)
        });
        started_rx.recv().expect("request started");
        gate.revoke();
        let error = pending
            .join()
            .expect("join caller")
            .expect_err("revocation must cancel request");
        assert!(error.contains("revoked during execution"), "{error}");
        release_tx.send(()).expect("release server");
        server.join().expect("join server");
    }

    #[test]
    fn one_absolute_deadline_covers_response_head_and_body() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read request");
                bytes.extend_from_slice(&chunk[..count]);
            }
            thread::sleep(Duration::from_millis(125));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n");
            thread::sleep(Duration::from_millis(125));
            let _ = stream.write_all(b"x");
        });

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build client runtime");
        let started = Instant::now();
        let gate = AuthorizationGate::new();
        let error = runtime
            .block_on(send_one_with_options(
                ordinary_request(&gate, address),
                Duration::from_millis(200),
                gate.generation.clone(),
                gate.gate_id,
                true,
            ))
            .expect_err("combined head/body delay must exceed one deadline");
        assert!(error.contains("single absolute"), "{error}");
        assert!(started.elapsed() < Duration::from_millis(240));
        server.join().expect("join server");
    }

    #[test]
    fn encoded_response_body_is_bounded_incrementally() {
        let body = vec![b'x'; MAX_RESPONSE_BODY_BYTES + 1];
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let (address, server) = serve_one_response(response);

        let (gate, client) = test_client();
        let error =
            send(&client, ordinary_request(&gate, address)).expect_err("oversized body must fail");
        assert!(error.contains("exceeded 1048576 encoded bytes"), "{error}");
        server.join().expect("join server");
    }

    #[test]
    fn gzip_bomb_stays_encoded_below_the_body_cap() {
        let decoded = vec![0_u8; MAX_RESPONSE_BODY_BYTES + 1];
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&decoded).expect("compress body");
        let encoded = encoder.finish().expect("finish gzip stream");
        assert!(encoded.len() < MAX_RESPONSE_BODY_BYTES / 100);

        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            encoded.len()
        )
        .into_bytes();
        response.extend_from_slice(&encoded);
        let (address, server) = serve_one_response(response);

        let (gate, client) = test_client();
        let actual = send(&client, ordinary_request(&gate, address)).expect("read encoded body");
        assert_eq!(
            actual.body, encoded,
            "automatic decompression must stay off"
        );
        server.join().expect("join server");
    }

    #[test]
    fn every_url_ip_literal_spelling_is_refused_before_it_can_bypass_the_resolver() {
        let gate = AuthorizationGate::new();
        let checked_addr = "203.0.113.10:8080".parse().expect("literal address");
        for name in [
            "127.0.0.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "127.1",
            "127.0.1",
            "[::1]",
            "user@example.test",
            "example.test:443",
        ] {
            let scope = RequestScope {
                scheme: "http".to_owned(),
                tls_server_name: name.to_owned(),
                checked_addr,
                host_header: "example.test".to_owned(),
                path_and_query: "/".to_owned(),
                user_agent: FIREFOX_UA.to_owned(),
                headers: Vec::new(),
                accept_invalid_loopback_cert: false,
            };
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("an IP-literal or authority URI host must not be authorized");
            assert!(error.contains("DNS"), "{name}: {error}");
        }
    }
}
