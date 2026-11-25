//! Browser-profile HTTP transport isolated on a private Tokio thread.
//!
//! The public boundary intentionally contains only standard-library types. Tokio and
//! every `wreq` type stay below the worker thread entry point.

use std::{
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use futures_util::StreamExt;

const MAX_REQUEST_DURATION: Duration = Duration::from_secs(10);
const RESPONSE_CHUNKS: usize = 4;
const MAX_CHUNK_BYTES: usize = 64 * 1024;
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
/// Its [`fmt::Debug`] output uses the redacted form of the approved scope.
#[derive(Clone)]
pub struct Authorization {
    valid_until: Instant,
    generation: u64,
    gate_id: u64,
    decision_id: u64,
    approved: RequestScope,
    claimed: Arc<AtomicBool>,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization")
            .field("valid_until", &self.valid_until)
            .field("generation", &self.generation)
            .field("gate_id", &self.gate_id)
            .field("decision_id", &self.decision_id)
            .field("approved", &self.approved)
            .field("claimed", &self.claimed.load(Ordering::Acquire))
            .finish()
    }
}

/// Gate-owned authorization state, kept separate from backend capacity.
#[derive(Clone, Debug)]
pub struct AuthorizationGate {
    gate_id: u64,
    generation: Arc<AtomicU64>,
    next_decision: Arc<AtomicU64>,
}

impl AuthorizationGate {
    /// Creates a gate with an independent revocation generation.
    #[must_use]
    pub fn new() -> Self {
        Self {
            gate_id: NEXT_GATE_ID.fetch_add(1, Ordering::SeqCst),
            generation: Arc::new(AtomicU64::new(0)),
            next_decision: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Creates a single-use authorization bound to the complete request scope.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid scope or an overflowing deadline.
    pub fn authorize_for(
        &self,
        valid_for: Duration,
        approved: &RequestScope,
    ) -> Result<Authorization, String> {
        validate_request_scope(approved)?;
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

    /// Invalidates every outstanding authorization from this gate.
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
///
/// # Errors
///
/// Returns an error when the User-Agent is not a supported browser family.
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
///
/// The HTTP method is structurally fixed to GET by this transport implementation.
/// Debug output redacts every target and header value.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestScope {
    /// Browser profile used for the TLS and HTTP/1 fingerprint.
    pub profile: BrowserProfile,
    pub scheme: String,
    pub tls_server_name: String,
    pub checked_addr: SocketAddr,
    pub host_header: String,
    pub path_and_query: String,
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
    /// Test support only. Production must leave certificate verification on.
    pub accept_invalid_certificate: bool,
}

impl fmt::Debug for RequestScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestScope")
            .field("profile", &self.profile)
            .field("scheme", &self.scheme)
            .field("tls_server_name", &"<redacted>")
            .field("checked_addr", &self.checked_addr)
            .field("host_header", &"<redacted>")
            .field("path_and_query", &"<redacted>")
            .field("user_agent", &"<redacted>")
            .field("headers", &RedactedHeaders(self.headers.len()))
            .field(
                "accept_invalid_certificate",
                &self.accept_invalid_certificate,
            )
            .finish()
    }
}

struct RedactedHeaders(usize);

impl fmt::Debug for RedactedHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} redacted header values>", self.0)
    }
}

/// One request handed across the standard-library channel boundary.
/// Debug output nests only the redacted authorization and scope forms.
#[derive(Clone)]
pub struct Request {
    pub authorization: Authorization,
    pub scope: RequestScope,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("authorization", &self.authorization)
            .field("scope", &self.scope)
            .finish()
    }
}

/// A response head plus a bounded, backpressured body stream.
/// Debug output redacts every header value and the body stream.
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Response headers as names and uninterpreted bytes.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Encoded response chunks. Automatic decompression is disabled.
    pub body: ResponseBody,
    /// Number of calls into the address-pinning resolver.
    pub resolver_calls: usize,
    /// Name of the private worker thread, for diagnostics.
    pub worker_thread: String,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("headers", &RedactedHeaders(self.headers.len()))
            .field("body", &"<encoded body stream>")
            .field("resolver_calls", &self.resolver_calls)
            .field("worker_thread", &self.worker_thread)
            .finish()
    }
}

/// Receiver for encoded response chunks from the bounded worker channel.
#[derive(Debug)]
pub struct ResponseBody {
    rx: mpsc::Receiver<Vec<u8>>,
    terminal: Arc<Mutex<Option<String>>>,
    busy: Arc<AtomicBool>,
    released: AtomicBool,
}

impl ResponseBody {
    /// Blocks until the next chunk, clean end of body, or terminal error.
    ///
    /// # Errors
    ///
    /// Returns a worker, transport, deadline, or cancellation error after all
    /// already-delivered chunks have been consumed.
    pub fn recv(&self) -> Result<Option<Vec<u8>>, String> {
        self.rx.recv().map_or_else(
            |_| {
                self.release();
                self.terminal
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .map_or(Ok(None), Err)
            },
            |chunk| Ok(Some(chunk)),
        )
    }

    /// Collects at most `max_bytes` of the encoded body.
    ///
    /// The limit is enforced incrementally and does not trust `Content-Length`.
    /// Dropping the receiver after a limit or allocation error cancels the worker's
    /// body delivery while preserving the bounded streaming path for other callers.
    ///
    /// # Errors
    ///
    /// Returns the same terminal error as [`Self::recv`], or an error before
    /// allocating or appending bytes that would exceed `max_bytes`.
    pub fn collect_limited(self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut body = Vec::new();
        while let Some(chunk) = self.recv()? {
            let observed = body
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| "response body length overflowed usize".to_owned())?;
            if observed > max_bytes {
                return Err(format!(
                    "response body exceeds {max_bytes}-byte collection limit (observed at least {observed} bytes)"
                ));
            }
            body.try_reserve_exact(chunk.len()).map_err(|error| {
                format!(
                    "cannot reserve {observed} bytes within the {max_bytes}-byte response body limit: {error}"
                )
            })?;
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.busy.store(false, Ordering::Release);
        }
    }
}

impl Drop for ResponseBody {
    fn drop(&mut self) {
        self.release();
    }
}

struct ResponseHead {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    resolver_calls: usize,
    worker_thread: String,
}

enum Command {
    Send {
        request: Box<Request>,
        head: mpsc::SyncSender<Result<ResponseHead, String>>,
        body: mpsc::SyncSender<Vec<u8>>,
        terminal: Arc<Mutex<Option<String>>>,
    },
    Shutdown,
}

/// Synchronous facade over a `wreq` client owned by one private Tokio thread.
pub struct ImpersonateClient {
    tx: mpsc::SyncSender<Command>,
    gate_id: u64,
    generation: Arc<AtomicU64>,
    busy: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

/// Exclusive backend capacity acquired before the final authorization/spend.
pub struct SendPermit<'a> {
    client: &'a ImpersonateClient,
    release_on_drop: bool,
}

impl ImpersonateClient {
    /// Starts the named private current-thread Tokio worker.
    ///
    /// # Errors
    ///
    /// Returns an error when the OS thread or Tokio runtime cannot start.
    pub fn spawn(gate: AuthorizationGate) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel(0);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let gate_id = gate.gate_id;
        let generation = gate.generation;
        let worker_generation = generation.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("teapot-impersonate-tokio".to_owned())
            .spawn(move || worker_main(rx, ready_tx, worker_generation, gate_id, worker_stop))
            .map_err(|error| format!("spawn impersonate worker: {error}"))?;

        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|error| format!("start impersonate worker: {error}"))??;
        Ok(Self {
            tx,
            gate_id,
            generation,
            busy: Arc::new(AtomicBool::new(false)),
            stop,
            worker: Some(worker),
        })
    }

    /// Acquires the sole request slot before the caller performs its final spend.
    ///
    /// # Errors
    ///
    /// Returns an error while another response is still in flight or undrained.
    pub fn try_reserve(&self) -> Result<SendPermit<'_>, String> {
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                "impersonate backend busy; re-enter the gate before retrying".to_owned()
            })?;
        Ok(SendPermit {
            client: self,
            release_on_drop: true,
        })
    }
}

impl SendPermit<'_> {
    /// Sends one fully authorized request and returns after its head arrives.
    ///
    /// # Errors
    ///
    /// Returns an authorization, worker, connection, TLS, or response-head error.
    pub fn send(mut self, request: Request) -> Result<Response, String> {
        validate_authorization(&request, &self.client.generation, self.client.gate_id, true)?;
        let (head_tx, head_rx) = mpsc::sync_channel(1);
        let (body_tx, body_rx) = mpsc::sync_channel(RESPONSE_CHUNKS);
        let terminal = Arc::new(Mutex::new(None));
        self.client
            .tx
            .send(Command::Send {
                request: Box::new(request),
                head: head_tx,
                body: body_tx,
                terminal: terminal.clone(),
            })
            .map_err(|error| format!("impersonate worker stopped: {error}"))?;
        let head = head_rx
            .recv()
            .map_err(|error| format!("impersonate worker dropped response head: {error}"))??;
        self.release_on_drop = false;
        Ok(Response {
            status: head.status,
            headers: head.headers,
            body: ResponseBody {
                rx: body_rx,
                terminal,
                busy: self.client.busy.clone(),
                released: AtomicBool::new(false),
            },
            resolver_calls: head.resolver_calls,
            worker_thread: head.worker_thread,
        })
    }
}

impl Drop for SendPermit<'_> {
    fn drop(&mut self) {
        if self.release_on_drop {
            self.client.busy.store(false, Ordering::Release);
        }
    }
}

impl Drop for ImpersonateClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.tx.send(Command::Shutdown);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn worker_main(
    rx: mpsc::Receiver<Command>,
    ready_tx: mpsc::SyncSender<Result<(), String>>,
    generation: Arc<AtomicU64>,
    gate_id: u64,
    stop: Arc<AtomicBool>,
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
            Command::Send {
                request,
                head,
                body,
                terminal,
            } => {
                runtime.block_on(deliver_one(
                    *request,
                    generation.clone(),
                    gate_id,
                    stop.clone(),
                    head,
                    body,
                    terminal,
                ));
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

async fn deliver_one(
    request: Request,
    generation: Arc<AtomicU64>,
    gate_id: u64,
    stop: Arc<AtomicBool>,
    head: mpsc::SyncSender<Result<ResponseHead, String>>,
    body: mpsc::SyncSender<Vec<u8>>,
    terminal: Arc<Mutex<Option<String>>>,
) {
    let mut head = Some(head);
    let result = send_one_with_options(
        request,
        MAX_REQUEST_DURATION,
        generation,
        gate_id,
        stop,
        false,
        &mut head,
        &body,
    )
    .await;
    if let Err(error) = result {
        if let Some(head) = head.take() {
            let _ = head.send(Err(error));
        } else {
            *terminal.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_one_with_options(
    request: Request,
    max_duration: Duration,
    generation: Arc<AtomicU64>,
    gate_id: u64,
    stop: Arc<AtomicBool>,
    claim: bool,
    head: &mut Option<mpsc::SyncSender<Result<ResponseHead, String>>>,
    body: &mpsc::SyncSender<Vec<u8>>,
) -> Result<(), String> {
    validate_authorization(&request, &generation, gate_id, claim)?;
    let now = Instant::now();
    let configured_deadline = now
        .checked_add(max_duration)
        .ok_or_else(|| "request deadline overflow".to_owned())?;
    let absolute_deadline = request.authorization.valid_until.min(configured_deadline);
    let approved_generation = request.authorization.generation;
    tokio::select! {
        result = send_one_inner(request, generation.clone(), gate_id, head, body) => result,
        () = tokio::time::sleep_until(tokio::time::Instant::from_std(absolute_deadline)) => {
            Err("request exceeded its single absolute authorization deadline".to_owned())
        }
        () = watch_revocation(generation, approved_generation) => {
            Err("request authorization was revoked during execution".to_owned())
        }
        () = watch_stop(stop) => {
            Err("impersonate client stopped during execution".to_owned())
        }
    }
}

async fn watch_stop(stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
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
    head: &mut Option<mpsc::SyncSender<Result<ResponseHead, String>>>,
    body: &mpsc::SyncSender<Vec<u8>>,
) -> Result<(), String> {
    validate_request_scope(&request.scope)?;
    validate_authorization(&request, &generation, gate_id, false)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = CheckedResolver {
        expected_name: request.scope.tls_server_name.clone(),
        checked_addr: request.scope.checked_addr,
        calls: calls.clone(),
    };

    let client = wreq::Client::builder()
        .emulation(wreq_profile(request.scope.profile))
        // wreq 6.0.0-rc.31 cannot decouple HTTP/2 :authority from the URI
        // authority used for TLS SNI. Restrict the backend to HTTP/1 so the one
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
        .tls_cert_verification(!request.scope.accept_invalid_certificate)
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|error| format!("build wreq client: {}", wreq_error_kind(&error)))?;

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
        .map_err(|error| format!("send wreq request: {}", wreq_error_kind(&error)))?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    let response_head = ResponseHead {
        status,
        headers,
        resolver_calls: calls.load(Ordering::SeqCst),
        worker_thread: thread::current().name().unwrap_or("unnamed").to_owned(),
    };
    head.take()
        .ok_or_else(|| "response head was already delivered".to_owned())?
        .send(Ok(response_head))
        .map_err(|_| "response head receiver dropped".to_owned())?;

    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|error| format!("read wreq response: {}", wreq_error_kind(&error)))?;
        for bounded in chunk.chunks(MAX_CHUNK_BYTES) {
            send_chunk(body, bounded.to_vec()).await?;
        }
    }
    Ok(())
}

// Display can include the request URI and source text. Use only typed error
// predicates when returning transport failures to callers.
fn wreq_error_kind(error: &wreq::Error) -> &'static str {
    match error {
        error if error.is_timeout() => "transport timed out",
        error if error.is_dns() => "name resolution failed",
        error if error.is_connection_reset() => "connection reset",
        error if error.is_tls() => "TLS setup failed",
        error if error.is_connect() => "connection failed",
        error if error.is_body() || error.is_decode() => "body stream failed",
        error if error.is_builder() => "configuration failed",
        _ => "transport failed",
    }
}

async fn send_chunk(body: &mpsc::SyncSender<Vec<u8>>, mut chunk: Vec<u8>) -> Result<(), String> {
    loop {
        match body.try_send(chunk) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Full(returned)) => {
                chunk = returned;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err("response body receiver dropped".to_owned());
            }
        }
    }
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
    let selected = profile_for_user_agent(&request.user_agent)?;
    if selected != request.profile {
        return Err("browser profile does not match the User-Agent family".to_owned());
    }
    if request.accept_invalid_certificate && !request.checked_addr.ip().is_loopback() {
        return Err("invalid certificates may be accepted only for loopback tests".to_owned());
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

const fn wreq_profile(profile: BrowserProfile) -> wreq_util::Profile {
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
#[must_use]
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
    const PATH_MARKER: &str = "path-error-marker-4581";
    const QUERY_MARKER: &str = "query-error-marker-20fc";
    const HEADER_MARKER: &str = "header-error-marker-5fdc";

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
            profile: BrowserProfile::Firefox151,
            scheme: "http".to_owned(),
            tls_server_name: "does-not-exist.invalid".to_owned(),
            checked_addr: address,
            host_header: "host-is-separate.example".to_owned(),
            path_and_query: "/".to_owned(),
            user_agent: FIREFOX_UA.to_owned(),
            headers: Vec::new(),
            accept_invalid_certificate: false,
        }
    }

    fn ordinary_request(gate: &AuthorizationGate, address: SocketAddr) -> Request {
        request(gate, ordinary_scope(address))
    }

    fn credential_scope(address: SocketAddr) -> RequestScope {
        let mut scope = ordinary_scope(address);
        scope.path_and_query = format!("/{PATH_MARKER}?token={QUERY_MARKER}");
        scope.headers = vec![(
            "Authorization".to_owned(),
            format!("Bearer {HEADER_MARKER}"),
        )];
        scope
    }

    fn assert_no_request_credentials(error: &str) {
        for marker in [PATH_MARKER, QUERY_MARKER, HEADER_MARKER] {
            assert!(
                !error.contains(marker),
                "transport error exposed request data"
            );
        }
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

    #[derive(Clone, Copy, Debug)]
    enum OversizedFraming {
        FixedLength,
        Chunked,
        UntilClose,
    }

    fn serve_oversized_response(
        framing: OversizedFraming,
    ) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
        const PAYLOAD: [u8; 8 * 1024] = [b'x'; 8 * 1024];
        const WRITES: usize = 16 * 1024;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind oversized response");
        let address = listener.local_addr().expect("oversized response address");
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept oversized response");
            stream
                .set_write_timeout(Some(Duration::from_millis(500)))
                .expect("set oversized response write timeout");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read oversized request");
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..count]);
            }

            let head = match framing {
                OversizedFraming::FixedLength => format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    PAYLOAD.len() * WRITES
                ),
                OversizedFraming::Chunked => {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        .to_owned()
                }
                OversizedFraming::UntilClose => {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned()
                }
            };
            if stream.write_all(head.as_bytes()).is_err() {
                return;
            }

            for _ in 0..WRITES {
                if server_stop.load(Ordering::Acquire) {
                    return;
                }
                let result = match framing {
                    OversizedFraming::Chunked => stream
                        .write_all(b"2000\r\n")
                        .and_then(|()| stream.write_all(&PAYLOAD))
                        .and_then(|()| stream.write_all(b"\r\n")),
                    OversizedFraming::FixedLength | OversizedFraming::UntilClose => {
                        stream.write_all(&PAYLOAD)
                    }
                };
                if result.is_err() {
                    return;
                }
            }
        });
        (address, stop, server)
    }

    fn assert_collection_limit_cancels(framing: OversizedFraming) {
        const LIMIT: usize = 1024;

        let (address, stop, server) = serve_oversized_response(framing);
        let (gate, client) = test_client();
        let response = send(&client, ordinary_request(&gate, address)).expect("response head");
        let error = response
            .body
            .collect_limited(LIMIT)
            .expect_err("oversized response must be refused");
        assert!(
            error.contains("exceeds 1024-byte collection limit"),
            "{framing:?}: {error}"
        );
        let (next_address, next_server) = serve_one_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
        );
        let next_client = Arc::new(client);
        let next_gate = gate;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let next = thread::spawn(move || {
            let result = send(&next_client, ordinary_request(&next_gate, next_address))
                .and_then(|response| response.body.collect_limited(2));
            done_tx.send(result).expect("return next request");
        });
        assert_eq!(
            done_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or_else(|error| {
                    panic!("{framing:?}: worker did not cancel limited response: {error}")
                })
                .expect("request after limit refusal"),
            b"ok",
            "{framing:?}: worker must accept a request after cancellation"
        );

        stop.store(true, Ordering::Release);
        next.join().expect("join request after limit refusal");
        next_server.join().expect("join next response server");
        server.join().expect("join oversized response server");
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
    fn credential_bearing_debug_output_redacts_nested_values() {
        const COOKIE: &str = "cookie-debug-marker-2afc2a";
        const AUTHORIZATION: &str = "authorization-debug-marker-d52751";
        const QUERY: &str = "query-debug-marker-da6500";
        const USER_AGENT: &str = "user-agent-debug-marker-09baa1";
        const CLIENT_HINT: &str = "client-hint-debug-marker-9460ce";
        const API_KEY: &str = "api-key-debug-marker-87dfc9";
        const SET_COOKIE: &str = "set-cookie-debug-marker-d34bf6";
        const CLIENT_DATA: &str = "client-data-debug-marker-f4af9b";

        let gate = AuthorizationGate::new();
        let mut scope = ordinary_scope("127.0.0.1:443".parse().expect("test address"));
        scope.path_and_query = format!("/?token={QUERY}");
        scope.user_agent = format!("{FIREFOX_UA} {USER_AGENT}");
        scope.headers = vec![
            ("Cookie".to_owned(), format!("session={COOKIE}")),
            (
                "Authorization".to_owned(),
                format!("Bearer {AUTHORIZATION}"),
            ),
            ("Sec-CH-UA".to_owned(), CLIENT_HINT.to_owned()),
            ("X-Api-Key".to_owned(), API_KEY.to_owned()),
        ];
        let authorization = authorization(&gate, &scope);
        let request = Request {
            authorization: authorization.clone(),
            scope: scope.clone(),
        };

        let request_debug =
            format!("scope={scope:?} authorization={authorization:?} request={request:?}");
        assert!(request_debug.contains("RequestScope"), "{request_debug}");
        assert!(request_debug.contains("Authorization"), "{request_debug}");
        assert!(request_debug.contains("Request"), "{request_debug}");
        assert!(
            request_debug.contains("<4 redacted header values>"),
            "{request_debug}"
        );

        let (body_tx, body_rx) = mpsc::sync_channel(1);
        drop(body_tx);
        let response = Response {
            status: 200,
            headers: vec![
                ("Set-Cookie".to_owned(), SET_COOKIE.as_bytes().to_vec()),
                ("X-Client-Data".to_owned(), CLIENT_DATA.as_bytes().to_vec()),
            ],
            body: ResponseBody {
                rx: body_rx,
                terminal: Arc::new(Mutex::new(None)),
                busy: Arc::new(AtomicBool::new(true)),
                released: AtomicBool::new(false),
            },
            resolver_calls: 1,
            worker_thread: "teapot-impersonate-tokio".to_owned(),
        };
        let response_debug = format!("response={response:?}");
        assert!(response_debug.contains("Response"), "{response_debug}");
        assert!(
            response_debug.contains("<2 redacted header values>"),
            "{response_debug}"
        );

        let nested_debug = format!("{request_debug} {response_debug}");
        for marker in [
            COOKIE,
            AUTHORIZATION,
            QUERY,
            USER_AGENT,
            CLIENT_HINT,
            API_KEY,
            SET_COOKIE,
            CLIENT_DATA,
        ] {
            assert!(
                !nested_debug.contains(marker),
                "credential marker leaked through Debug: {marker} in {nested_debug}"
            );
        }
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
                    profile: BrowserProfile::Firefox151,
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
                    accept_invalid_certificate: false,
                },
            ),
        )
        .expect("send request");
        assert_eq!(response.status, 200);
        assert_eq!(response.resolver_calls, 1);
        assert_eq!(response.worker_thread, "teapot-impersonate-tokio");
        assert_eq!(
            response.body.collect_limited(2).expect("collect body"),
            b"ok"
        );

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
            assert_eq!(
                response.body.collect_limited(2).expect("collect body"),
                b"ok"
            );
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
            profile: BrowserProfile::Firefox151,
            scheme: "http".to_owned(),
            tls_server_name: "bad.invalid".to_owned(),
            checked_addr: address,
            host_header: "example.test".to_owned(),
            path_and_query: "/".to_owned(),
            user_agent: FIREFOX_UA.to_owned(),
            headers: vec![("X-Bad".to_owned(), "one\r\ntwo".to_owned())],
            accept_invalid_certificate: false,
        };
        let error = gate
            .authorize_for(Duration::from_secs(30), &scope)
            .expect_err("newline-bearing header must not be authorized");
        assert!(error.contains("invalid value"), "{error}");
    }

    #[test]
    fn userinfo_is_refused_without_echoing_credentials() {
        const USERINFO_MARKER: &str = "userinfo-error-marker-5e48";
        let gate = AuthorizationGate::new();
        let address = "127.0.0.1:9".parse().expect("literal address");
        let base = ordinary_scope(address);
        let authority = format!("user:{USERINFO_MARKER}@example.test");
        for (scope, diagnosis) in [
            (
                RequestScope {
                    tls_server_name: authority.clone(),
                    ..base.clone()
                },
                "DNS",
            ),
            (
                RequestScope {
                    path_and_query: format!("http://{authority}/"),
                    ..base.clone()
                },
                "must start",
            ),
            (
                RequestScope {
                    host_header: authority,
                    ..base
                },
                "Host",
            ),
        ] {
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("userinfo must be refused");
            assert!(
                !error.contains(USERINFO_MARKER),
                "userinfo appeared in error"
            );
            assert!(error.contains(diagnosis), "missing {diagnosis} diagnostic");
        }
    }

    #[test]
    fn connection_refusal_reports_only_the_failure_kind() {
        let socket = tokio::net::TcpSocket::new_v4().expect("create unlistening socket");
        socket
            .bind("127.0.0.1:0".parse().expect("loopback address"))
            .expect("bind unlistening socket");
        let address = socket.local_addr().expect("socket address");
        let (gate, client) = test_client();
        let error = send(&client, request(&gate, credential_scope(address)))
            .expect_err("a socket without a listener must refuse the connection");
        assert_no_request_credentials(&error);
        assert_eq!(error, "send wreq request: connection failed");
    }

    #[test]
    fn truncated_response_body_reports_only_the_failure_kind() {
        let (address, server) = serve_one_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nok".to_vec(),
        );
        let (gate, client) = test_client();
        let response = send(&client, request(&gate, credential_scope(address)))
            .expect("response head arrives before truncation");
        let error = response
            .body
            .collect_limited(5)
            .expect_err("truncated body must fail during collection");
        assert_no_request_credentials(&error);
        assert_eq!(error, "read wreq response: body stream failed");
        server.join().expect("join truncated response server");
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
                profile: BrowserProfile::Firefox151,
                scheme: "http".to_owned(),
                tls_server_name: "reserved.invalid".to_owned(),
                checked_addr: address,
                host_header: "approved.example".to_owned(),
                path_and_query: "/".to_owned(),
                user_agent: FIREFOX_UA.to_owned(),
                headers: vec![(name.to_owned(), "unchecked".to_owned())],
                accept_invalid_certificate: false,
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
            String::new(),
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
        let first_gate = gate;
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
        let Err(error) = client.try_reserve() else {
            panic!("busy backend must not reserve a second request");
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
            first
                .join()
                .expect("join first caller")
                .expect("first response")
                .body
                .collect_limited(2)
                .expect("collect first body"),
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
        expired.authorization.valid_until = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("one millisecond before now");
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

        let mut changed_profile = approved.clone();
        changed_profile.scope.profile = BrowserProfile::Chrome149;
        let error = send(&client, changed_profile).expect_err("changed profile must fail");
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
        changed_tls_verification.scope.accept_invalid_certificate = true;
        let error = send(&client, changed_tls_verification)
            .expect_err("changed TLS verification mode must fail");
        assert!(error.contains("scope does not match"), "{error}");

        assert_eq!(
            send(&client, approved.clone())
                .expect("approved request")
                .body
                .collect_limited(2)
                .expect("collect approved body"),
            b"ok"
        );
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
        let caller = client;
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

        let started = Instant::now();
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone()).expect("start worker");
        let scope = credential_scope(address);
        let request = Request {
            authorization: gate
                .authorize_for(Duration::from_millis(200), &scope)
                .expect("authorize request"),
            scope,
        };
        let response = send(&client, request).expect("receive response head before deadline");
        let error = response
            .body
            .collect_limited(1)
            .expect_err("combined head/body delay must exceed one deadline");
        assert_no_request_credentials(&error);
        assert!(error.contains("single absolute"), "{error}");
        assert!(started.elapsed() < Duration::from_millis(240));
        server.join().expect("join server");
    }

    #[test]
    fn bounded_collection_refuses_and_cancels_oversized_fixed_length_body() {
        assert_collection_limit_cancels(OversizedFraming::FixedLength);
    }

    #[test]
    fn bounded_collection_refuses_and_cancels_oversized_chunked_body() {
        assert_collection_limit_cancels(OversizedFraming::Chunked);
    }

    #[test]
    fn bounded_collection_refuses_and_cancels_oversized_until_close_body() {
        assert_collection_limit_cancels(OversizedFraming::UntilClose);
    }

    #[test]
    fn response_body_is_chunk_bounded_and_holds_single_flight_capacity() {
        let body = vec![b'x'; 1024 * 1024 + 1];
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let (address, server) = serve_one_response(response);

        let (gate, client) = test_client();
        let response = send(&client, ordinary_request(&gate, address)).expect("response head");
        assert!(
            client.try_reserve().is_err(),
            "body retains backend capacity"
        );
        let mut actual = Vec::new();
        while let Some(chunk) = response.body.recv().expect("stream body") {
            assert!(
                chunk.len() <= MAX_CHUNK_BYTES,
                "chunk was {} bytes",
                chunk.len()
            );
            actual.extend_from_slice(&chunk);
        }
        assert_eq!(actual, body);
        assert!(
            client.try_reserve().is_ok(),
            "drained body releases capacity"
        );
        server.join().expect("join server");
    }

    #[test]
    fn gzip_bomb_stays_encoded() {
        let decoded = vec![0_u8; 1024 * 1024 + 1];
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&decoded).expect("compress body");
        let encoded_body = encoder.finish().expect("finish gzip stream");
        assert!(encoded_body.len() < 1024 * 1024 / 100);

        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            encoded_body.len()
        )
        .into_bytes();
        response.extend_from_slice(&encoded_body);
        let (address, server) = serve_one_response(response);

        let (gate, client) = test_client();
        let actual = send(&client, ordinary_request(&gate, address)).expect("read encoded body");
        assert_eq!(
            actual
                .body
                .collect_limited(encoded_body.len())
                .expect("collect encoded body"),
            encoded_body,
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
                profile: BrowserProfile::Firefox151,
                scheme: "http".to_owned(),
                tls_server_name: name.to_owned(),
                checked_addr,
                host_header: "example.test".to_owned(),
                path_and_query: "/".to_owned(),
                user_agent: FIREFOX_UA.to_owned(),
                headers: Vec::new(),
                accept_invalid_certificate: false,
            };
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("an IP-literal or authority URI host must not be authorized");
            assert!(error.contains("DNS"), "{name}: {error}");
        }
    }
}
