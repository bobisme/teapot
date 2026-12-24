//! The engine's client of the out-of-band interaction server's API
//! (bn-a4rr, notes/oob-layout.md section 5, docs/oob.md).
//!
//! The engine is the API's only client, and this is its one HTTPS client.
//! Every call goes the same way, and each step is a check `oob status`
//! reports on its own:
//!
//! 1. **config**: `[oob]` names the server, its pin and the session secret
//!    that holds the client secret (`SESSION.NAME`). The value is read from
//!    `project.db` only toward an origin the session admits, and is
//!    registered with the masker ([`teapot_core::redact::literal`]) before
//!    any request carries it, so no log line or stored record can hold it.
//! 2. **resolve**: the host resolves as the upstream connector resolves
//!    (the project's pinned hosts first, then the system). Under
//!    `--enforce` an unpinned name never resolves.
//! 3. **policy**: every address is asked of the pass gate with
//!    [`Gate::check_address`](crate::gate::Gate::check_address), the check
//!    the upstream path makes for originated traffic. Under `--enforce`
//!    that is playpen's policy. A refused address is never dialled, and
//!    teapot never widens the sandbox for the server.
//! 4. **connect**: the allowed address is dialled with the gate-checked
//!    [`TcpDialer`]: the address checked is the address connected to.
//! 5. **pin**: TLS with [`teapot_oob::cert::PinnedVerifier`] only: the
//!    certificate must have the pinned SHA-256, and the handshake signature
//!    is still checked. No system roots, no plain HTTP, no fallback.
//! 6. **credential**: the request carries `Authorization: Bearer`; a `401`
//!    means the server does not know the secret (a removed client, or a
//!    wrong value).
//!
//! The API answers one request per connection, so each call opens its own,
//! and asks the gate before it dials. The status line is read first: a
//! success is read up to the bound its caller sets (at most
//! [`MAX_ANSWER`] bytes), any other status up to [`MAX_ERROR_ANSWER`], so
//! no success bound ever hides an error (a `401` stays
//! `oob-credential-refused`).
//!
//! Owner: bn-a4rr.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt as _, AsyncWriteExt as _};
use asupersync::tls::TlsConnector;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use teapot_api::registry::{ArgClass, CommandError, CommandLine};
use teapot_core::names::canonical::{CanonicalName, WireHost, canonicalize_server_name};
use teapot_core::session::{Secret, SecretName, SessionName};
use teapot_oob::cert::{Pin, PinnedVerifier};
use teapot_store::config::Config;
use teapot_store::config::oob::{self as oob_config, Oob, Server};
use teapot_store::project::ProjectDir;

use crate::engine::EngineCtx;
use crate::text::display_safe;
use crate::upstream::dial::{Dial, TcpDialer};

/// The longest answer read: a page of 100 interactions at their largest
/// (32 KiB head and 64 KiB body, base64) fits.
pub const MAX_ANSWER: usize = 32 * 1024 * 1024;
/// The longest body of an answer that is not a success (`2xx`), whatever
/// bound the caller set for a success. The server's error bodies are one
/// short JSON object (`teapot_oob::wire::Error`).
pub const MAX_ERROR_ANSWER: usize = 64 * 1024;
/// Interactions asked for per page.
pub const PAGE: usize = 100;
/// The dial timeout.
const DIAL: Duration = Duration::from_secs(10);
/// The TLS handshake timeout.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// One request and its whole answer.
const EXCHANGE: Duration = Duration::from_secs(30);

/// A step that failed: which check, and the error a command returns.
#[derive(Debug)]
pub struct Failure {
    /// `config`, `resolve`, `policy`, `connect`, `pin` or `credential`.
    pub check: &'static str,
    /// The error.
    pub error: CommandError,
}

impl Failure {
    const fn new(check: &'static str, error: CommandError) -> Self {
        Self { check, error }
    }
}

impl From<Failure> for CommandError {
    fn from(f: Failure) -> Self {
        f.error
    }
}

/// The project's `[oob]`, read and checked.
#[derive(Debug, Clone)]
pub struct Binding {
    /// The API's host and port.
    pub server: Server,
    /// `https://host:port`.
    pub origin: String,
    /// The pin.
    pub pin: Pin,
    /// The session holding the client secret.
    pub session: SessionName,
    /// The secret's name in it.
    pub secret: SecretName,
    /// bn-9ys7f: `oob.excluded-sources`; a blind label keeps them.
    pub excluded: Vec<oob_config::SourceNet>,
}

impl Binding {
    /// `oob.client` as configured: `SESSION.NAME`, never the value.
    #[must_use]
    pub fn secret_ref(&self) -> String {
        format!("{}.{}", self.session, self.secret)
    }

    /// The pin as text.
    #[must_use]
    pub fn pin_text(&self) -> String {
        self.pin.to_string()
    }
}

fn config_error(message: String, fix: CommandLine) -> Failure {
    Failure::new(
        "config",
        CommandError::usage("oob-not-configured", message).with_fix(fix),
    )
}

/// The `[oob]` section as written (for `oob status` to show).
///
/// # Errors
///
/// The config does not load.
pub fn section(project: &ProjectDir) -> Result<Oob, Failure> {
    Config::load(&project.config_path())
        .and_then(|c| c.section::<Oob>())
        .map_err(|e| {
            Failure::new(
                "config",
                CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list"),
            )
        })
}

/// Reads `[oob]` and checks it is whole.
///
/// # Errors
///
/// `oob-not-configured` (exit 1) naming the missing or malformed key and
/// the `config set` that fixes it.
pub fn binding(project: &ProjectDir) -> Result<Binding, Failure> {
    let oob = section(project)?;
    let Some(server_text) = oob.server.as_deref() else {
        return Err(config_error(
            "this project names no out-of-band interaction server: oob.server is not set"
                .to_owned(),
            CommandLine::fixed("teapot config set oob.server https://oob.example.test:8443"),
        ));
    };
    let server = oob_config::parse_server(server_text).map_err(|why| {
        config_error(
            why,
            CommandLine::fixed("teapot config set oob.server https://oob.example.test:8443"),
        )
    })?;
    let pin_fix = || CommandLine::withheld("teapot config set oob.pin PIN");
    let Some(pin_text) = oob.pin.as_deref() else {
        return Err(config_error(
            "oob.pin is not set: the API is trusted only by its certificate pin, which `teapot oob serve` and `teapot oob client add` print".to_owned(),
            pin_fix(),
        ));
    };
    let pin: Pin = pin_text
        .parse()
        .map_err(|_| config_error("oob.pin is sha256: and 64 hex digits".to_owned(), pin_fix()))?;
    let secret_fix = || CommandLine::fixed("teapot config set oob.client oob.client");
    let Some(secret_text) = oob.client.as_deref() else {
        return Err(config_error(
            "oob.client is not set: it names the session secret that holds the client secret, SESSION.NAME".to_owned(),
            secret_fix(),
        ));
    };
    let (session, secret) =
        oob_config::parse_secret(secret_text).map_err(|why| config_error(why, secret_fix()))?;
    let excluded = oob_config::parse_excluded(oob.excluded_sources.as_deref().unwrap_or_default())
        .map_err(|why| {
            config_error(
                why,
                CommandLine::fixed("teapot config set oob.excluded-sources '[]'"),
            )
        })?;
    let origin = server.origin();
    Ok(Binding {
        server,
        origin,
        pin,
        session,
        secret,
        excluded,
    })
}

/// The command that stores the client secret where `binding` names it.
fn store_secret_line(binding: &Binding) -> CommandLine {
    CommandLine::with_classed(
        "teapot sessions create {} --origin {} --secret {}=@FILE",
        &[
            (ArgClass::Kept, &binding.session),
            (ArgClass::Url, &binding.origin),
            (ArgClass::Kept, &binding.secret),
        ],
    )
}

/// The client secret, read from `project.db` and registered with the
/// masker before it is returned.
///
/// # Errors
///
/// `oob-secret-missing` (no such session or secret), `oob-secret-origin`
/// (the session's origins do not admit the server: a session secret goes
/// only where its session lets it), `oob-secret-unmaskable` (a value the
/// masker cannot hold is never sent), store errors. No error carries the
/// value.
pub fn client_secret(project: &ProjectDir, binding: &Binding) -> Result<Secret, Failure> {
    let fail = |e: CommandError| Failure::new("config", e);
    let conn = teapot_store::open::open_read(project)
        .map_err(|e| fail(CommandError::system("store-unavailable", e.to_string())))?;
    let session = teapot_store::sessions::load(&conn, &binding.session)
        .map_err(|e| fail(CommandError::system("store-unavailable", e.to_string())))?
        .ok_or_else(|| {
            fail(
                CommandError::usage(
                    "oob-secret-missing",
                    format!(
                        "oob.client names the session {}, which does not exist; store the client secret `teapot oob client add` printed in a session secret",
                        binding.session
                    ),
                )
                .with_fix(store_secret_line(binding)),
            )
        })?;
    let host = &binding.server.host;
    let wire_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    if !session
        .origins()
        .iter()
        .any(|o| o.matches("https", &wire_host, binding.server.port))
    {
        return Err(fail(
            CommandError::usage(
                "oob-secret-origin",
                format!(
                    "the session {}'s origins do not admit {}, so its secrets may not go there",
                    binding.session, binding.origin
                ),
            )
            .with_fix(CommandLine::with_classed(
                "teapot sessions set {} --add-origin {}",
                &[
                    (ArgClass::Kept, &binding.session),
                    (ArgClass::Url, &binding.origin),
                ],
            )),
        ));
    }
    let value = teapot_store::sessions::secret(&conn, &binding.session, &binding.secret)
        .map_err(|e| fail(CommandError::system("store-unavailable", e.to_string())))?
        .ok_or_else(|| {
            fail(
                CommandError::usage(
                    "oob-secret-missing",
                    format!(
                        "the session {} has no secret named {}",
                        binding.session, binding.secret
                    ),
                )
                .with_fix(store_secret_line(binding)),
            )
        })?;
    teapot_core::redact::literal::register(value.expose_secret().as_bytes()).map_err(|e| {
        fail(CommandError::usage(
            "oob-secret-unmaskable",
            format!(
                "the client secret in {} cannot be masked ({e}), so it is never sent; a secret `teapot oob client add` printed always can",
                binding.secret_ref()
            ),
        ))
    })?;
    Ok(value)
}

/// Where the server resolved to.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// The canonical name; `None` for an address literal.
    pub name: Option<CanonicalName>,
    /// The addresses, in the order they are tried.
    pub addrs: Vec<SocketAddr>,
}

/// Resolves the server as the connector resolves an upstream host.
///
/// # Errors
///
/// `oob-resolve` with the `hosts add` that pins the name.
pub fn resolve(ctx: &EngineCtx, binding: &Binding) -> Result<Resolved, Failure> {
    let host = &binding.server.host;
    let port = binding.server.port;
    let fail = |reason: &'static str, message: String, name: &str| {
        Failure::new(
            "resolve",
            CommandError::system(reason, message).with_fix(CommandLine::with_classed(
                "teapot hosts add {}=ADDR",
                &[(ArgClass::Kept, &name)],
            )),
        )
    };
    let wire = if let Ok(ip) = host.parse::<IpAddr>() {
        WireHost::Address(ip)
    } else {
        canonicalize_server_name(host.as_bytes()).map_err(|e| {
            Failure::new(
                "config",
                CommandError::usage(
                    "oob-not-configured",
                    format!("oob.server's host does not read: {e}"),
                )
                .with_fix("teapot config set oob.server https://oob.example.test:8443"),
            )
        })?
    };
    let (name, ips) = match wire {
        WireHost::Address(ip) => (None, vec![ip]),
        WireHost::Name(name) => {
            let hosts =
                crate::commands::hosts::pins(ctx).map_err(|e| Failure::new("resolve", e))?;
            let pins = crate::upstream::system_resolver::pin_table(&hosts);
            let found = match pins.get(name.as_str()) {
                Some(pinned) => pinned.to_vec(),
                None => crate::commands::hosts::system_lookup(name.as_str()).map_err(|e| {
                    let message = if e.is_no_such_name() {
                        format!(
                            "{name} does not resolve; under enforcement an unpinned name never does"
                        )
                    } else {
                        format!(
                            "{name} could not be resolved: {}",
                            display_safe(&e.to_string())
                        )
                    };
                    fail("oob-resolve", message, name.as_str())
                })?,
            };
            (Some(name), found)
        }
        _ => {
            return Err(Failure::new(
                "config",
                CommandError::usage(
                    "oob-not-configured",
                    "oob.server's host is not a name or an address",
                )
                .with_fix("teapot config set oob.server https://oob.example.test:8443"),
            ));
        }
    };
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for ip in ips {
        let addr = SocketAddr::new(ip.to_canonical(), port);
        if !addrs.contains(&addr) && addrs.len() < 16 {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() {
        let shown = name
            .as_ref()
            .map_or_else(|| host.clone(), |n| n.as_str().to_owned());
        return Err(fail(
            "oob-resolve",
            format!("{shown} resolved to no address"),
            &shown,
        ));
    }
    Ok(Resolved { name, addrs })
}

/// The addresses the pass gate allows, in order: the same address check
/// the upstream path makes for originated traffic.
///
/// # Errors
///
/// Exit 4 with the gate's code and reason when it allows none.
pub fn admitted(ctx: &EngineCtx, resolved: &Resolved) -> Result<Vec<SocketAddr>, Failure> {
    let mut allowed = Vec::new();
    let mut first = None;
    for &addr in &resolved.addrs {
        match ctx.gate.check_address(addr, None, resolved.name.as_ref()) {
            Ok(_) => allowed.push(addr),
            Err(refusal) => {
                first.get_or_insert(refusal);
            }
        }
    }
    if !allowed.is_empty() {
        return Ok(allowed);
    }
    Err(policy_refusal(first))
}

/// The `policy` failure for the gate's first `refusal` (exit 4).
fn policy_refusal(refusal: Option<crate::gate::Refusal>) -> Failure {
    let refusal = refusal.unwrap_or_else(|| {
        crate::gate::Refusal::new(
            crate::gate::RefusalCode::PassInvalid,
            "no address to ask about",
        )
    });
    let mut error = CommandError::refused(
        refusal.code(),
        format!(
            "the pass does not allow the out-of-band server: {}; teapot never widens the pass or the sandbox for it",
            refusal.line_without_fix()
        ),
    );
    if let Some(fix) = refusal.fix {
        error = error.with_fix(fix);
    }
    Failure::new("policy", error)
}

/// What the verifier saw.
#[derive(Debug, Default)]
struct Seen(Mutex<Option<Pin>>);

/// [`PinnedVerifier`] with a note of the certificate it was shown, for the
/// `pin` check's message. It decides nothing itself.
#[derive(Debug)]
struct Noting {
    inner: PinnedVerifier,
    seen: Arc<Seen>,
}

impl ServerCertVerifier for Noting {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.seen.0.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Pin::of(end_entity.as_ref()));
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The TLS configuration: teapot's crypto provider ([`teapot_tls::provider`]),
/// the safe default versions, `http/1.1`, no resumption, and only the pinned
/// certificate trusted.
fn tls_config(pin: Pin, seen: Arc<Seen>) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = teapot_tls::provider();
    let verifier = Arc::new(Noting {
        inner: PinnedVerifier::new(pin, &provider),
        seen,
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// One API answer.
#[derive(Debug)]
pub struct Answer {
    /// The status.
    pub status: u16,
    /// Header names (lowercase) and values.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// bn-283t: the engine's time just before the request was written,
    /// after the TLS handshake (the earliest the server can have read it).
    pub written_ns: i64,
    /// bn-76hd: the engine's time just after the whole answer was read (the
    /// latest the server can have written it).
    pub read_ns: i64,
}

impl Answer {
    /// The first value of header `name` (lowercase).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The error code of a JSON error body, display-safe and bounded.
    #[must_use]
    pub fn error_code(&self) -> String {
        serde_json::from_slice::<teapot_oob::wire::Error>(&self.body).map_or_else(
            |_| String::new(),
            |e| teapot_core::redact::cut_for_message(&display_safe(&e.error), 64),
        )
    }
}

/// A connection to the API that passed the config, resolve, policy and
/// pin checks; [`Api::call`] opens a new one per request.
pub struct Api<'a> {
    ctx: &'a EngineCtx,
    /// The binding.
    pub binding: Binding,
    secret: Secret,
    /// Where the server resolved to.
    pub resolved: Resolved,
}

impl std::fmt::Debug for Api<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the secret.
        f.debug_struct("Api")
            .field("origin", &self.binding.origin)
            .finish_non_exhaustive()
    }
}

impl<'a> Api<'a> {
    /// Reads the binding and the secret, resolves the server and asks the
    /// gate, so a command the pass does not allow refuses before it does
    /// anything. Nothing is sent yet, and the answer is not kept:
    /// [`Api::call`] asks the gate again before every dial.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn prepare(ctx: &'a EngineCtx) -> Result<Self, Failure> {
        let binding = binding(&ctx.project)?;
        Self::prepare_with(ctx, binding)
    }

    /// [`Api::prepare`] with the binding read already.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn prepare_with(ctx: &'a EngineCtx, binding: Binding) -> Result<Self, Failure> {
        let secret = client_secret(&ctx.project, &binding)?;
        let resolved = resolve(ctx, &binding)?;
        admitted(ctx, &resolved)?;
        Ok(Self {
            ctx,
            binding,
            secret,
            resolved,
        })
    }

    fn unreachable(&self, message: &str) -> Failure {
        Failure::new(
            "connect",
            CommandError::system(
                "oob-unreachable",
                format!(
                    "cannot reach the out-of-band server {}: {message}",
                    self.binding.origin
                ),
            )
            .with_fix("teapot oob status"),
        )
    }

    /// A connection to the first address the gate admits that answers.
    /// Every dial is admitted by a gate decision made just before it, on
    /// the live state: a window that ended or a stop latched since an
    /// earlier call refuses this one (exit 4), and nothing is sent.
    async fn dial(&self, cx: &Cx) -> Result<(<TcpDialer as Dial>::Stream, SocketAddr), Failure> {
        // bn-1n7ys: these calls hold no ticket.
        if let Some(refused) = self.ctx.stop.shutdown_refusal() {
            return Err(Failure::new("policy", refused.into()));
        }
        let mut last = None;
        let mut refused = None;
        for &addr in &self.resolved.addrs {
            if let Err(refusal) =
                self.ctx
                    .gate
                    .check_address(addr, None, self.resolved.name.as_ref())
            {
                refused.get_or_insert(refusal);
                continue;
            }
            match TcpDialer.dial(cx, addr, DIAL).await {
                Ok(stream) => return Ok((stream, addr)),
                Err(e) => last = Some(e.to_string()),
            }
        }
        Err(last.map_or_else(
            || policy_refusal(refused),
            |last| self.unreachable(&display_safe(&last)),
        ))
    }

    /// Sends one request and reads its answer. `target` is the path and
    /// query; `body` is JSON or empty. `max_success` bounds the body of a
    /// `2xx` answer; any other status is read up to [`MAX_ERROR_ANSWER`]
    /// and mapped as an error.
    ///
    /// # Errors
    ///
    /// The `connect`, `pin` or `credential` check failed (a `401` is
    /// `oob-credential-refused`), or the answer is malformed. Other
    /// statuses are returned for the caller.
    pub async fn call(
        &self,
        cx: &Cx,
        method: &str,
        target: &str,
        body: &[u8],
        max_success: usize,
    ) -> Result<(Answer, SocketAddr), Failure> {
        // bn-1bpsq: a call holds no ticket, so the engine's shutdown ends it
        // here: dropped, its connection closes.
        let mut stop = self.ctx.shutdown.receiver();
        let mut stopping = std::pin::pin!(stop.wait());
        let mut call = Box::pin(self.call_to_end(cx, method, target, body, max_success));
        std::future::poll_fn(|task| {
            if let Poll::Ready(done) = call.as_mut().poll(task) {
                return Poll::Ready(done);
            }
            stopping.as_mut().poll(task).map(|()| {
                Err(self.unreachable(
                    "the engine is stopping, so the call was cut; the server may have acted on it",
                ))
            })
        })
        .await
    }

    async fn call_to_end(
        &self,
        cx: &Cx,
        method: &str,
        target: &str,
        body: &[u8],
        max_success: usize,
    ) -> Result<(Answer, SocketAddr), Failure> {
        let (tcp, addr) = self.dial(cx).await?;
        let seen = Arc::new(Seen::default());
        let config = tls_config(self.binding.pin, Arc::clone(&seen))
            .map_err(|e| Failure::new("pin", CommandError::system("oob-tls", e.to_string())))?;
        let connector = TlsConnector::new(config);
        let handshake = connector.connect_with_cx(cx, teapot_oob::cert::SERVER_NAME, tcp);
        let mut tls = match asupersync::time::timeout(cx.now(), HANDSHAKE, Box::pin(handshake))
            .await
        {
            Ok(Ok(tls)) => tls,
            Ok(Err(e)) => {
                let seen = *seen.0.lock().unwrap_or_else(PoisonError::into_inner);
                return Err(match seen {
                    Some(pin) if pin != self.binding.pin => Failure::new(
                        "pin",
                        CommandError::system(
                            "oob-pin-mismatch",
                            format!(
                                "{addr} presented the certificate {pin}, not oob.pin {}; nothing was sent. If the server's data directory was made again, confirm the new pin with its operator before you change oob.pin",
                                self.binding.pin
                            ),
                        )
                        .with_fix("teapot oob status"),
                    ),
                    _ => Failure::new(
                        "pin",
                        CommandError::system(
                            "oob-tls",
                            format!(
                                "the TLS handshake with {addr} failed: {}; is it the API listener (`--api`) of `teapot oob serve`?",
                                display_safe(&e.to_string())
                            ),
                        )
                        .with_fix("teapot oob status"),
                    ),
                });
            }
            Err(_) => {
                return Err(self.unreachable(&format!("no TLS handshake from {addr} within 10 s")));
            }
        };
        let host_header = self.binding.origin.trim_start_matches("https://");
        let mut request = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {}\r\n",
            self.secret.expose_secret()
        )
        .into_bytes();
        if !body.is_empty() {
            request.extend_from_slice(b"Content-Type: application/json\r\n");
        }
        request.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        request.extend_from_slice(body);
        let now_ns =
            || i64::try_from(self.ctx.clock.now_utc().unix_timestamp_nanos()).unwrap_or(i64::MAX);
        let (mut written_ns, mut read_ns) = (0_i64, 0_i64);
        let exchange = async {
            written_ns = now_ns();
            tls.write_all(&request).await?;
            tls.flush().await?;
            let answer = read_answer(&mut tls, max_success).await;
            read_ns = now_ns();
            answer
        };
        let answer = asupersync::time::timeout(cx.now(), EXCHANGE, Box::pin(exchange)).await;
        zeroize_vec(&mut request);
        let mut answer = match answer {
            Ok(Ok(answer)) => answer,
            Ok(Err(ReadError::TooLarge { status, len, max })) => {
                return Err(Failure::new(
                    "connect",
                    CommandError::system(
                        "oob-answer-too-large",
                        format!(
                            "{addr} answered {method} {} with {status} and {len} bytes, past the {max} this answer may hold; nothing of it was kept",
                            display_safe(target.split('?').next().unwrap_or_default())
                        ),
                    ),
                ));
            }
            Ok(Err(ReadError::Io(e))) => {
                return Err(self.unreachable(&display_safe(&e.to_string())));
            }
            Err(_) => {
                return Err(self.unreachable(&format!("no whole answer from {addr} within 30 s")));
            }
        };
        if answer.status == 401 {
            return Err(Failure::new("credential", self.credential_refused()));
        }
        answer.written_ns = written_ns;
        answer.read_ns = read_ns;
        Ok((answer, addr))
    }

    fn credential_refused(&self) -> CommandError {
        CommandError::system(
            "oob-credential-refused",
            format!(
                "the out-of-band server refused the client secret in {}: the client was removed on the server, or the secret is not the one `teapot oob client add` printed. Ask the server's operator for a client (`teapot oob client add NAME`), then store its secret: remove the session and create it again with the new value",
                self.binding.secret_ref()
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions remove {}",
            &[(ArgClass::Kept, &self.binding.session)],
        ))
    }

    /// The engine this client belongs to.
    #[must_use]
    pub const fn ctx(&self) -> &'a EngineCtx {
        self.ctx
    }
}

fn zeroize_vec(bytes: &mut Vec<u8>) {
    zeroize::Zeroize::zeroize(bytes);
}

/// A read answer head: where the body starts, the status, the headers and
/// the body's length.
type Head = (usize, u16, Vec<(String, String)>, usize);

/// The longest answer head read.
const MAX_ANSWER_HEAD: usize = 16 * 1024;

/// Why an answer was not read.
#[derive(Debug)]
enum ReadError {
    /// The connection failed, or the answer is not one.
    Io(std::io::Error),
    /// Its `Content-Length` is past the bound for its status
    /// ([`body_cap`]): nothing of the body was kept.
    TooLarge { status: u16, len: usize, max: usize },
}

impl From<std::io::Error> for ReadError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// The most body bytes an answer with `status` may hold: `max_success` for
/// a success (`2xx`), [`MAX_ERROR_ANSWER`] for any other status. The cap
/// follows the status, so a caller's bound for a success (the listed
/// length of a raw export) never applies to an error.
const fn body_cap(status: u16, max_success: usize) -> usize {
    if status >= 200 && status < 300 {
        max_success
    } else {
        MAX_ERROR_ANSWER
    }
}

/// Reads one answer: a head of at most [`MAX_ANSWER_HEAD`] bytes, then
/// exactly `Content-Length` bytes, which must be [`body_cap`] of its status
/// or fewer. No byte past the `Content-Length` is read.
async fn read_answer<S>(stream: &mut S, max_success: usize) -> Result<Answer, ReadError>
where
    S: asupersync::io::AsyncRead + Unpin,
{
    use std::io::{Error, ErrorKind};
    let bad = |m: &str| ReadError::Io(Error::new(ErrorKind::InvalidData, m.to_owned()));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0_u8; 16 * 1024];
    let mut parsed: Option<Head> = None;
    loop {
        // Ask for no more than the rest of the body once its length is known.
        let want = match &parsed {
            Some((end, _, _, len)) => {
                let rest = (end + len).saturating_sub(buf.len());
                if rest == 0 {
                    break;
                }
                rest.min(chunk.len())
            }
            None => chunk.len(),
        };
        let n = match stream.read(&mut chunk[..want]).await {
            Ok(n) => n,
            // A peer that closes without close_notify after a whole answer.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            return Err(bad("the answer ended early"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if parsed.is_some() {
            continue;
        }
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            if buf.len() > MAX_ANSWER_HEAD {
                return Err(bad("the answer head is longer than 16 KiB"));
            }
            continue;
        };
        if end > MAX_ANSWER_HEAD {
            return Err(bad("the answer head is longer than 16 KiB"));
        }
        let head =
            std::str::from_utf8(&buf[..end]).map_err(|_| bad("the answer head is not text"))?;
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|l| l.strip_prefix("HTTP/1.1 "))
            .and_then(|l| l.get(..3))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| bad("the answer has no HTTP/1.1 status line"))?;
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let len = headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .and_then(|(_, v)| v.parse::<usize>().ok())
            .ok_or_else(|| bad("the answer has no Content-Length"))?;
        let max = body_cap(status, max_success);
        if len > max {
            return Err(ReadError::TooLarge { status, len, max });
        }
        // What came with the head must not run past the body.
        if buf.len() > end + 4 + len {
            return Err(bad("the answer holds more than its Content-Length"));
        }
        parsed = Some((end + 4, status, headers, len));
    }
    let Some((start, status, headers, _)) = parsed else {
        return Err(bad("the answer has no head"));
    };
    Ok(Answer {
        status,
        headers,
        body: buf.split_off(start),
        written_ns: 0,
        read_ns: 0,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use rustls::{
        CertificateError, ClientConfig, ClientConnection, ServerConfig, ServerConnection,
    };
    use teapot_test_support::tls_signatures::{NEW_WITH_AWS_LC, P521_OTHER_KEY, P521_SHA512};

    use super::*;

    const REQUEST: &[u8] = b"GET /v1/health HTTP/1.1\r\nAuthorization: Bearer SECRET\r\n\r\n";

    /// A client whose request is queued before the handshake meets a server
    /// that presents `leaf` and signs with `key`: the client's verdict, and
    /// what the server read of the request.
    fn meet(client: ClientConfig, leaf: &[u8], key: &[u8]) -> (Result<(), rustls::Error>, Vec<u8>) {
        let provider = teapot_tls::provider();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));
        let key = provider.key_provider.load_private_key(key).expect("key");
        let chain = vec![CertificateDer::from(leaf.to_vec())];
        // A resolver: rustls does not compare the key with the certificate.
        let presented = SingleCertAndKey::from(CertifiedKey::new(chain, key));
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(presented));
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut server = ServerConnection::new(Arc::new(server)).expect("server");
        let name = ServerName::try_from(teapot_oob::cert::SERVER_NAME).expect("name");
        let mut client = ClientConnection::new(Arc::new(client), name).expect("client");
        client.writer().write_all(REQUEST).expect("queue");

        let (mut verdict, mut got) = (Ok(()), Vec::new());
        for _ in 0..5 {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).expect("client writes");
            }
            let mut rest = &wire[..];
            while !rest.is_empty() {
                server.read_tls(&mut rest).expect("server reads");
                // The client's alert is an error here; its verdict says why.
                let Ok(state) = server.process_new_packets() else {
                    break;
                };
                let mut plain = vec![0; state.plaintext_bytes_to_read()];
                server.reader().read_exact(&mut plain).expect("plaintext");
                got.extend(plain);
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).expect("server writes");
            }
            let mut rest = &wire[..];
            while verdict.is_ok() && !rest.is_empty() {
                client.read_tls(&mut rest).expect("client reads");
                verdict = client.process_new_packets().map(|_| ());
            }
        }
        (verdict, got)
    }

    /// Both clients that trust one pin: this module's, and teapot-oob's.
    fn pinned_to(pin: Pin) -> [ClientConfig; 2] {
        [
            tls_config(pin, Arc::default()).expect("config"),
            teapot_oob::cert::pinned_client_config(pin).expect("config"),
        ]
    }

    /// bn-3mmjy: aws-lc-rs verifies more signature algorithms than ring did.
    /// The pin still decides: such a certificate is refused unless it is the
    /// pinned one, and then the server must have its key.
    #[test]
    fn a_new_signature_algorithm_does_not_get_past_the_pin() {
        let own = teapot_oob::cert::ApiCert::generate()
            .expect("certificate")
            .pin();
        for signed in &NEW_WITH_AWS_LC {
            for client in pinned_to(own) {
                assert_eq!(
                    meet(client, signed.leaf, signed.key),
                    (
                        Err(rustls::Error::InvalidCertificate(
                            CertificateError::ApplicationVerificationFailure
                        )),
                        Vec::new()
                    ),
                    "{}: another certificate",
                    signed.what
                );
            }
            // The algorithm is not what refused it.
            for client in pinned_to(Pin::of(signed.leaf)) {
                assert_eq!(
                    meet(client, signed.leaf, signed.key),
                    (Ok(()), REQUEST.to_vec()),
                    "{}: the pinned certificate",
                    signed.what
                );
            }
        }
        for client in pinned_to(Pin::of(P521_SHA512.leaf)) {
            assert_eq!(
                meet(client, P521_SHA512.leaf, P521_OTHER_KEY),
                (
                    Err(rustls::Error::InvalidCertificate(
                        CertificateError::BadSignature
                    )),
                    Vec::new()
                ),
                "the pinned certificate without its key"
            );
        }
    }
}
