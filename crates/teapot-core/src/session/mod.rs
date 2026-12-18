//! The session model (plan 9.3): a named identity.
//!
//! [`Session`] `{ name, jar, headers, login: Option<MacroName>, logged_out:
//! Option<LoggedOutRule>, csrf: CsrfState, state: Active | Paused { reason,
//! evidence: Vec<FlowId> } }`. `anon` is a reserved name ([`SessionRef::Anon`]):
//! a pseudo-session with no row, no cookies and no `Authorization` (bn-wef0
//! applies it). Sans-io: storage is `teapot_store::sessions` (the live part
//! and credential values, in `project.db`), the declared part (login macro
//! name, logged-out rule text, extra header names) is
//! `teapot_store::config::sessions`. A loaded [`Session`] carries both: the
//! store fills the live fields, the config the declared ones.
//!
//! # Secret values
//!
//! Cookie values, extra header values, CSRF tokens and credentials are
//! [`Secret`]s. A `Secret` has a redacting `Debug`, no `Display`, no
//! `Serialize`, and one accessor, [`Secret::expose_secret`], so a value
//! reaches a log, an error, an audit row or JSON output only through a
//! deliberate call that the leak suite (bn-pr9j) can grep for. The error
//! types here never carry a value.
//!
//! # Where credentials may go: origins
//!
//! A session's extra headers, its CSRF tokens, and the macro references
//! `{{secret:<session>.<name>}}` and `{{session.header.<name>}}` are sent
//! ONLY to a destination that matches one of the session's origins
//! ([`Session::origins`], at most [`MAX_ORIGINS`] [`OriginPattern`]s of
//! the form `scheme://host[:port]`, `*.` for subdomains). Every sender asks
//! one question, `sends_credentials_to(scheme, host, port)`
//! ([`Session::sends_credentials_to`]),
//! for the final destination of each request (after rules and edits). The
//! five places that implement this: the session stage (bn-wef0, extra
//! headers), the CSRF substitution (bn-1143), the macro runner's reference
//! resolution (bn-3v8u, with verify bn-1ocx), the login macro (bn-k64x) and
//! `t.sessions` (bn-1vwh).
//!
//! - Cookies follow cookie matching alone (`crate::cookie`), which already
//!   binds them to their domain and path.
//! - A session with no origins sends cookies only: its headers, tokens and
//!   secrets are never sent. A destination outside the origins gets the
//!   request without them (a macro step that needs a secret is refused);
//!   the caller says so with the reason word [`ORIGIN_REFUSAL`]
//!   (`session-origin`).
//! - `anon` has no origins and sends nothing of a session.
//!
//! So a macro file from a cloned repository that names another host cannot
//! move a session's credentials there.
//!
//! # Bounds
//!
//! | What | Bound |
//! |---|---|
//! | sessions per project (jars per project) | [`MAX_SESSIONS`] |
//! | session, secret and macro names | [`MAX_NAME_LEN`] bytes of `A-Z a-z 0-9 _ -`, starting with a letter or digit |
//! | extra headers per session | [`MAX_EXTRA_HEADERS`], values up to [`MAX_HEADER_VALUE_LEN`] |
//! | CSRF tokens per session | [`MAX_CSRF_TOKENS`], values up to [`MAX_TOKEN_LEN`] |
//! | credential secrets per session | [`MAX_SECRETS`], values up to [`MAX_SECRET_LEN`] |
//! | paused evidence | [`MAX_EVIDENCE`] flows, reason up to [`MAX_REASON_LEN`] |
//! | logged-out rule text | [`MAX_RULE_LEN`] |
//! | origins per session | [`MAX_ORIGINS`] patterns of up to [`MAX_ORIGIN_LEN`] bytes |
//! | cookies | `crate::cookie` |
//!
//! Owner: bn-39r3 (this file and the types the files below fill in). The
//! files beside it, each with its own owner:
//!
//! | File | What | Bone |
//! |---|---|---|
//! | `logged_out.rs` | compiling and evaluating [`LoggedOutRule`] (a filter expression over the response) and rule inference from an authenticated and an `anon` response | bn-2pcb |
//! | `csrf.rs` | token discovery in responses and substitution into requests, kept in [`CsrfState`] | bn-1143 |
//! | `login.rs` | login recognition (a login request; a response that sets a session cookie or returns a bearer token) | bn-17hn |
//!
//! M4, notes/m4-layout.md.

pub mod csrf;
pub mod logged_out;
pub mod login;
mod origin;
mod principal;

pub use origin::{MAX_ORIGIN_LEN, OriginError, OriginPattern};
pub use principal::{PRINCIPAL_VARIABLE, PrincipalRule, digest as principal_digest};

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use time::OffsetDateTime;

use crate::cookie::Jar;
use crate::flow::{FlowId, Headers};

/// Most sessions in one project (each has one jar).
pub const MAX_SESSIONS: usize = 256;
/// Longest session, secret or macro name, in bytes.
pub const MAX_NAME_LEN: usize = 64;
/// Most extra headers per session.
pub const MAX_EXTRA_HEADERS: usize = 32;
/// Longest extra header name, in bytes.
pub const MAX_HEADER_NAME_LEN: usize = 128;
/// Longest extra header value, in bytes.
pub const MAX_HEADER_VALUE_LEN: usize = 8 * 1024;
/// Most CSRF tokens tracked per session.
pub const MAX_CSRF_TOKENS: usize = 64;
/// Longest CSRF token name or source, in bytes.
pub const MAX_TOKEN_NAME_LEN: usize = 256;
/// Longest CSRF token value, in bytes.
pub const MAX_TOKEN_LEN: usize = 8 * 1024;
/// Most credential secrets per session.
pub const MAX_SECRETS: usize = 64;
/// Longest credential secret, in bytes.
pub const MAX_SECRET_LEN: usize = 64 * 1024;
/// Most evidence flows of a paused session.
pub const MAX_EVIDENCE: usize = 64;
/// Longest pause reason, in bytes.
pub const MAX_REASON_LEN: usize = 1024;
/// Longest logged-out rule text, in bytes.
pub const MAX_RULE_LEN: usize = 4096;
/// Most origin patterns per session.
pub const MAX_ORIGINS: usize = 16;

/// The reason word a sender gives when it leaves a session's headers,
/// tokens or secrets off a request (or refuses a step that needs them)
/// because the destination is outside the session's origins.
pub const ORIGIN_REFUSAL: &str = "session-origin";

/// The reserved pseudo-session: no cookies, no `Authorization`, no row.
pub const ANON: &str = "anon";

/// A secret value: a cookie, extra header value, CSRF token or credential.
///
/// `Debug` prints no part of it, and it has no `Display` and no
/// `Serialize`: the value is read only through [`Self::expose_secret`].
/// Its bytes are overwritten with zeros when it is dropped (review
/// cr-2htawl of bn-28z2: a removed session's tokens do not stay readable
/// in the process's memory).
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl zeroize::ZeroizeOnDrop for Secret {}

impl Secret {
    /// Wraps a value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The value. The one way to read it: every call is a place the value
    /// can leave, and the leak suite (bn-pr9j) looks for them.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Length in bytes (no part of the value).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// True when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Secret {
    /// bn-gg3q: the one way a secret goes into a command's reply, for the
    /// replies that show one on purpose: `teapot oob client add` (the
    /// client secret, shown once) and `proxy setup` and `proxy qr` (the
    /// setup URL, whose path is the secret). Every call is a place a secret
    /// leaves on purpose, so a reviewer can find them all by this name; the
    /// guard test `issued_secrets_only_in_their_replies` (teapot-api,
    /// `tests/issued_secrets.rs`) fails when another call or another reply
    /// type holds one.
    ///
    /// A [`Secret`] cannot be in a reply otherwise: it has no `Serialize`
    /// and no `Display`, and its `Debug` prints no part of it.
    ///
    /// ```compile_fail
    /// // A reply type is `Serialize`; a `Secret` field is refused.
    /// #[derive(serde::Serialize)]
    /// struct Reply {
    ///     secret: teapot_core::session::Secret,
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // No `Display`: the value cannot be formatted into text.
    /// let s = teapot_core::session::Secret::new("value");
    /// let _ = format!("{s}");
    /// ```
    ///
    /// ```
    /// let s = teapot_core::session::Secret::new("value");
    /// assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
    /// let issued = s.issue_to_reply();
    /// assert_eq!(format!("{issued:?}"), "Issued(<redacted>)");
    /// assert_eq!(serde_json::to_string(&issued).unwrap(), "\"value\"");
    /// ```
    #[must_use]
    pub const fn issue_to_reply(self) -> Issued {
        Issued(self)
    }
}

/// The JSON-schema key that marks a reply field holding an [`Issued`]
/// secret: the guard test lists every command whose result carries it.
pub const ISSUED_MARK: &str = "x-teapot-issued-secret";

/// A secret a reply shows on purpose (bn-gg3q).
///
/// Made only by [`Secret::issue_to_reply`]. It serializes as the plain string (the
/// reply's reader needs the value), `Debug` prints no part of it, and it has
/// no `Display`: text output reads it with [`Issued::shown`]. Its schema
/// carries [`ISSUED_MARK`] and `"readOnly": true`.
#[derive(Clone, PartialEq, Eq)]
pub struct Issued(Secret);

impl Issued {
    /// The value, for the text form of the one reply that shows it.
    #[must_use]
    pub fn shown(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Issued(<redacted>)")
    }
}

impl serde::Serialize for Issued {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.expose_secret())
    }
}

// A front end reads the reply it was sent back into its typed form; what it
// reads was issued already.
impl<'de> serde::Deserialize<'de> for Issued {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|v| Self(Secret(v)))
    }
}

impl schemars::JsonSchema for Issued {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Issued".into()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        "teapot_core::session::Issued".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = generator.subschema_for::<String>();
        schema.insert("readOnly".to_owned(), serde_json::Value::Bool(true));
        schema.insert(ISSUED_MARK.to_owned(), serde_json::Value::Bool(true));
        schema
    }
}

/// Per-host clearance credentials and the identity that earned them.
///
/// Credential-bearing fields use [`Secret`] so callers must explicitly expose
/// their values for persistence or use on a request.
#[derive(Clone, PartialEq, Eq)]
pub struct Clearance {
    /// Non-secret random identity of this exact credential record.
    pub record_id: ClearanceRecordId,
    /// Canonical host the clearance belongs to.
    pub host: String,
    /// Cookies keyed by name.
    pub cookies: BTreeMap<String, Secret>,
    /// User-Agent that earned the clearance.
    pub user_agent: Secret,
    /// Client hint values keyed by header name.
    pub client_hints: BTreeMap<String, Secret>,
    /// When the clearance was earned.
    pub earned_at: OffsetDateTime,
    /// Earliest known expiry of the clearance credentials.
    pub expires_at: Option<OffsetDateTime>,
    /// Effective-egress binding evidence on which the clearance was earned.
    pub egress: EgressIdentity,
}

/// Non-secret, cryptographically random identity of one clearance record.
///
/// A replacement always receives a new id, even when its host, expiry and
/// egress are unchanged. Prepared requests carry this id so replacement or
/// revoke-and-recreate cannot authorize bytes made from older credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClearanceRecordId([u8; 16]);

/// A persisted clearance record id was not in canonical lowercase hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the clearance record id is not canonical")]
pub struct ClearanceRecordIdError;

impl ClearanceRecordId {
    /// Builds an id from 128 random bits supplied by the caller.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Parses the canonical 32-lowercase-hex form.
    ///
    /// # Errors
    ///
    /// [`ClearanceRecordIdError`] when `text` is not canonical.
    pub fn parse(text: &str) -> Result<Self, ClearanceRecordIdError> {
        if text.len() != 32
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ClearanceRecordIdError);
        }
        let mut bytes = [0_u8; 16];
        for (at, byte) in bytes.iter_mut().enumerate() {
            let pair = &text[at * 2..at * 2 + 2];
            *byte = u8::from_str_radix(pair, 16).map_err(|_| ClearanceRecordIdError)?;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for ClearanceRecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for ClearanceRecordId {
    type Err = ClearanceRecordIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Canonical, non-secret binding evidence for one outbound transport.
///
/// The current representation describes only facts teapot controls: a
/// non-restartable transport generation, the selected upstream backend,
/// whether the request goes directly or through the configured, checked HTTP
/// proxy addresses, and (bn-inr9) the TLS ALPN offer the earning connection
/// made. It does not prove public egress, is not a public-IP guess, and
/// constructing it never performs network discovery.
///
/// The constructors give a route identity with no offer: what an egress
/// provider reports. [`EgressIdentity::with_alpn`] adds the offer when a
/// clearance is recorded. An `egress-v2` record, stored before teapot
/// recorded the offer, reads back with no offer too; the engine refuses to
/// apply such a record rather than guess the offer it was earned with.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EgressIdentity {
    generation: TransportGeneration,
    route: EgressRoute,
    backend: crate::flow::connection::UpstreamBackend,
    alpn: Option<AlpnOffer>,
}

/// The TLS ALPN protocol list a connection's `ClientHello` offered (bn-inr9).
///
/// A site that fingerprints TLS binds a clearance to the hello that earned
/// it, and the hello includes this list. A send that presents the clearance
/// must make the same offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AlpnOffer {
    /// `http/1.1` only: a send that does not offer HTTP/2, the native backend
    /// without HTTP/2, and the impersonation backend where the Host field is
    /// not the TLS name (or a clearance earned under this offer narrows it).
    Http1,
    /// `h2`, then `http/1.1`: the native backend with HTTP/2 offered, and
    /// the impersonation backend's browser profile where the Host field is
    /// the TLS name.
    H2Http1,
}

impl AlpnOffer {
    /// The protocol identifiers, in offered order.
    #[must_use]
    pub const fn protocols(self) -> &'static [&'static [u8]] {
        match self {
            Self::Http1 => &[b"http/1.1"],
            Self::H2Http1 => &[b"h2", b"http/1.1"],
        }
    }

    /// True when `h2` is offered.
    #[must_use]
    pub const fn offers_h2(self) -> bool {
        matches!(self, Self::H2Http1)
    }
}

impl fmt::Display for AlpnOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http1 => "http/1.1",
            Self::H2Http1 => "h2,http/1.1",
        })
    }
}

impl FromStr for AlpnOffer {
    type Err = EgressIdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "http/1.1" => Ok(Self::Http1),
            "h2,http/1.1" => Ok(Self::H2Http1),
            _ => Err(EgressIdentityError),
        }
    }
}

/// One non-restartable transport-instance generation.
///
/// The engine creates this from its random 128-bit instance id. An opaque
/// route identity that cannot prove effective public egress is valid only
/// within this generation; durable records therefore fail closed after a
/// restart or an explicit network-generation rollover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransportGeneration([u8; 16]);

/// The configured first hop represented by an [`EgressIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum EgressRoute {
    /// Teapot dials the admitted destination itself.
    Direct,
    /// Teapot tunnels through this canonical, credential-free HTTP proxy.
    HttpProxy {
        /// Canonical proxy host or address.
        host: crate::names::canonical::WireHost,
        /// Explicit proxy port.
        port: u16,
        /// Exact checked proxy addresses this transport instance may dial.
        addrs: Vec<std::net::SocketAddr>,
    },
}

/// A persisted egress identity was not in the canonical representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the egress binding evidence is not canonical")]
pub struct EgressIdentityError;

impl EgressIdentity {
    /// The form with a recorded ALPN offer (bn-inr9).
    const VERSION: &'static str = "egress-v3";
    /// The form stored before the offer was recorded: read, never applied.
    const UNRECORDED_VERSION: &'static str = "egress-v2";

    /// Identity for a direct route using `backend`, with no ALPN offer.
    #[must_use]
    pub const fn direct(
        generation: TransportGeneration,
        backend: crate::flow::connection::UpstreamBackend,
    ) -> Self {
        Self {
            generation,
            route: EgressRoute::Direct,
            backend,
            alpn: None,
        }
    }

    /// The same identity with the ALPN offer the earning connection made.
    #[must_use]
    pub const fn with_alpn(mut self, alpn: AlpnOffer) -> Self {
        self.alpn = Some(alpn);
        self
    }

    /// The ALPN offer the clearance was earned with; `None` for a route
    /// identity, or for a record stored before the offer was recorded.
    #[must_use]
    pub const fn alpn(&self) -> Option<AlpnOffer> {
        self.alpn
    }

    /// True when generation, route and backend are equal. The ALPN offer
    /// is not compared: a provider reports the route only.
    #[must_use]
    pub fn same_route(&self, other: &Self) -> bool {
        self.generation == other.generation
            && self.route == other.route
            && self.backend == other.backend
    }

    /// Identity for the configured HTTP proxy route using `backend` and the
    /// exact checked address sequence this transport may dial.
    ///
    /// `host` is canonicalized here. Credentials and paths are not accepted,
    /// so neither can enter durable provenance or audit text.
    ///
    /// # Errors
    ///
    /// [`EgressIdentityError`] when the host, port or address sequence is not
    /// canonical and bounded.
    pub fn http_proxy(
        generation: TransportGeneration,
        host: &str,
        port: u16,
        addrs: &[std::net::SocketAddr],
        backend: crate::flow::connection::UpstreamBackend,
    ) -> Result<Self, EgressIdentityError> {
        let host = crate::names::canonical::canonicalize_server_name(host.as_bytes())
            .map_err(|_| EgressIdentityError)?;
        Self::http_proxy_host(generation, host, port, addrs, backend)
    }

    /// Identity for an already-canonical configured HTTP proxy host.
    ///
    /// # Errors
    ///
    /// [`EgressIdentityError`] when the port/address sequence is invalid.
    pub fn http_proxy_host(
        generation: TransportGeneration,
        host: crate::names::canonical::WireHost,
        port: u16,
        addrs: &[std::net::SocketAddr],
        backend: crate::flow::connection::UpstreamBackend,
    ) -> Result<Self, EgressIdentityError> {
        if !matches!(
            &host,
            crate::names::canonical::WireHost::Name(_)
                | crate::names::canonical::WireHost::Address(_)
        ) || port == 0
            || addrs.is_empty()
            || addrs.len() > 32
            || addrs.iter().any(|addr| addr.port() != port)
        {
            return Err(EgressIdentityError);
        }
        let mut addrs = addrs.to_vec();
        for addr in &mut addrs {
            addr.set_ip(addr.ip().to_canonical());
        }
        if addrs
            .iter()
            .enumerate()
            .any(|(at, addr)| addrs[..at].contains(addr))
        {
            return Err(EgressIdentityError);
        }
        Ok(Self {
            generation,
            route: EgressRoute::HttpProxy { host, port, addrs },
            backend,
            alpn: None,
        })
    }

    /// Non-restartable transport generation represented by this identity.
    #[must_use]
    pub const fn generation(&self) -> TransportGeneration {
        self.generation
    }

    /// Configured route represented by this identity.
    #[must_use]
    pub const fn route(&self) -> &EgressRoute {
        &self.route
    }

    /// Upstream backend selected for the destination host.
    #[must_use]
    pub const fn backend(&self) -> crate::flow::connection::UpstreamBackend {
        self.backend
    }
}

impl fmt::Display for EgressIdentity {
    /// `egress-v3|…|<alpn>` with a recorded offer; the `egress-v2` form
    /// (no offer field) without one, so an old record round-trips unchanged.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let version = if self.alpn.is_some() {
            Self::VERSION
        } else {
            Self::UNRECORDED_VERSION
        };
        match &self.route {
            EgressRoute::Direct => {
                write!(f, "{version}|{}|direct|{}", self.generation, self.backend)?;
            }
            EgressRoute::HttpProxy { host, port, addrs } => {
                let host = match host {
                    crate::names::canonical::WireHost::Name(name) => name.to_string(),
                    crate::names::canonical::WireHost::Address(address) => {
                        address.to_canonical().to_string()
                    }
                };
                write!(
                    f,
                    "{version}|{}|http-proxy|{host}|{port}|{}|{}",
                    self.generation,
                    addrs
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                    self.backend
                )?;
            }
        }
        self.alpn.map_or(Ok(()), |alpn| write!(f, "|{alpn}"))
    }
}

impl FromStr for EgressIdentity {
    type Err = EgressIdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let fields = text.split('|').collect::<Vec<_>>();
        // bn-inr9: the v3 form ends with the ALPN offer; the v2 form has
        // none and reads back as unrecorded.
        let (fields, alpn) = match fields.split_first() {
            Some((&version, _)) if version == Self::VERSION => {
                let (alpn, rest) = fields.split_last().ok_or(EgressIdentityError)?;
                (rest, Some(alpn.parse::<AlpnOffer>()?))
            }
            Some((&version, _)) if version == Self::UNRECORDED_VERSION => (fields.as_slice(), None),
            _ => return Err(EgressIdentityError),
        };
        let identity = match fields {
            [_, generation, "direct", backend] => Self::direct(
                generation.parse()?,
                backend.parse().map_err(|_| EgressIdentityError)?,
            ),
            [_, generation, "http-proxy", host, port, addrs, backend] => {
                let addrs = addrs
                    .split(',')
                    .map(|addr| addr.parse().map_err(|_| EgressIdentityError))
                    .collect::<Result<Vec<_>, _>>()?;
                Self::http_proxy(
                    generation.parse()?,
                    host,
                    port.parse().map_err(|_| EgressIdentityError)?,
                    &addrs,
                    backend.parse().map_err(|_| EgressIdentityError)?,
                )?
            }
            _ => return Err(EgressIdentityError),
        };
        let identity = match alpn {
            Some(alpn) => identity.with_alpn(alpn),
            None => identity,
        };
        if identity.to_string() != text {
            return Err(EgressIdentityError);
        }
        Ok(identity)
    }
}

impl TransportGeneration {
    /// Parses the engine's 32-lowercase-hex instance id.
    ///
    /// # Errors
    ///
    /// [`EgressIdentityError`] when `text` is not the canonical form.
    pub fn parse(text: &str) -> Result<Self, EgressIdentityError> {
        if text.len() != 32
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(EgressIdentityError);
        }
        let mut bytes = [0_u8; 16];
        for (at, byte) in bytes.iter_mut().enumerate() {
            let pair = &text[at * 2..at * 2 + 2];
            *byte = u8::from_str_radix(pair, 16).map_err(|_| EgressIdentityError)?;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for TransportGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for TransportGeneration {
    type Err = EgressIdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Legacy flow-tag prefix used before clearance provenance moved into the
/// immutable flow record. The suffix is its canonical host.
///
/// New tags with this prefix are reserved and rejected. Readers recognize an
/// old stored tag only to migrate the loaded flow fail-closed; no runtime
/// authorization or redaction decision trusts an ordinary annotation.
pub const CLEARANCE_TAG_PREFIX: &str = "clearance:";

/// True when `tag` has the reserved legacy clearance-provenance spelling.
#[must_use]
pub fn is_clearance_tag(tag: &str) -> bool {
    tag.strip_prefix(CLEARANCE_TAG_PREFIX)
        .is_some_and(|host| !host.is_empty())
}

/// Removes identity values known to have come from a clearance before a
/// stored request is replayed or redirected to another origin.
///
/// The whole `Cookie` field is removed because a revoked or expired record no
/// longer provides the names needed to split an old clearance cookie from
/// other captured cookies. The current session and clearance managers may
/// then rebuild the request from their live state. Ordinary untagged requests
/// never call this helper.
pub fn strip_clearance_identity(headers: &mut Headers) {
    headers.retain(|header| !header.is(b"cookie") && !is_clearance_identity_header(header.name()));
}

/// True for a header a clearance record sets as browser identity, any case.
///
/// These are `User-Agent`, `Sec-CH-UA` and every `Sec-CH-UA-*` client hint.
/// The clearance manager overwrites them on a send to a cleared host, so a
/// caller that must keep its own value there (bn-2bvs: a probe's marker)
/// never puts one in them. The `Cookie` field is not one: a record replaces
/// only its own cookie names in it.
#[must_use]
pub fn is_clearance_identity_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"user-agent")
        || name.eq_ignore_ascii_case(b"sec-ch-ua")
        || name
            .get(..b"sec-ch-ua-".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"sec-ch-ua-"))
}

impl fmt::Debug for Clearance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Clearance")
            .field("record_id", &self.record_id)
            .field("host", &self.host)
            .field("earned_at", &self.earned_at)
            .field("expires_at", &self.expires_at)
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[test]
fn clearance_debug_omits_credentials_and_keeps_non_secret_egress() {
    let generation =
        TransportGeneration::parse("00000000000000000000000000000001").expect("generation");
    let clearance = Clearance {
        record_id: ClearanceRecordId::from_bytes([1; 16]),
        host: "legacy.example.test".to_owned(),
        cookies: BTreeMap::from([("clearance".to_owned(), Secret::new("cookie-marker"))]),
        user_agent: Secret::new("identity-marker"),
        client_hints: BTreeMap::from([("Sec-CH-UA".to_owned(), Secret::new("hint-marker"))]),
        earned_at: OffsetDateTime::UNIX_EPOCH,
        expires_at: None,
        egress: EgressIdentity::direct(
            generation,
            crate::flow::connection::UpstreamBackend::Native,
        ),
    };
    for shown in [format!("{clearance:?}"), format!("{clearance:#?}")] {
        assert!(shown.contains("legacy.example.test"));
        for value in ["cookie-marker", "identity-marker", "hint-marker"] {
            assert!(!shown.contains(value), "{shown}");
        }
        assert!(shown.contains("Direct"), "{shown}");
        assert!(shown.contains("Native"), "{shown}");
    }
}

#[cfg(test)]
#[test]
fn clearance_record_id_has_one_canonical_non_secret_form() {
    let id = ClearanceRecordId::from_bytes([0xab; 16]);
    let text = "abababababababababababababababab";
    assert_eq!(id.to_string(), text);
    assert_eq!(text.parse::<ClearanceRecordId>(), Ok(id));
    assert!(
        "ABABABABABABABABABABABABABABABAB"
            .parse::<ClearanceRecordId>()
            .is_err()
    );
    assert!("abab".parse::<ClearanceRecordId>().is_err());
}

#[cfg(test)]
#[test]
fn egress_identity_is_canonical_non_secret_and_round_trips() {
    use crate::flow::connection::UpstreamBackend;

    let generation =
        TransportGeneration::parse("00000000000000000000000000000001").expect("generation");
    let proxy = ["192.0.2.44:3128".parse().expect("proxy address")];
    let proxy_v6 = ["[2001:db8::1]:8080".parse().expect("proxy address")];
    let values = [
        EgressIdentity::direct(generation, UpstreamBackend::Native),
        EgressIdentity::http_proxy(
            generation,
            "Proxy.Example.Test",
            3128,
            &proxy,
            UpstreamBackend::Impersonate,
        )
        .expect("proxy"),
        EgressIdentity::http_proxy(
            generation,
            "2001:db8::1",
            8080,
            &proxy_v6,
            UpstreamBackend::Native,
        )
        .expect("address"),
    ];
    for value in values {
        for value in [
            value.clone(),
            value.clone().with_alpn(AlpnOffer::Http1),
            value.with_alpn(AlpnOffer::H2Http1),
        ] {
            let text = value.to_string();
            assert_eq!(text.parse::<EgressIdentity>(), Ok(value));
            assert!(!text.contains('@'));
            assert!(!text.contains("password"));
        }
    }
    for bad in [
        "egress-v3|00000000000000000000000000000001|direct|native",
        "egress-v3|00000000000000000000000000000001|direct|native|h2",
        "egress-v3|00000000000000000000000000000001|direct|native|http/1.1,h2",
        "egress-v2|00000000000000000000000000000001|direct|native|http/1.1",
        "192.0.2.11",
        "egress-v2|00000000000000000000000000000001|direct|NATIVE",
        "egress-v2|00000000000000000000000000000001|http-proxy|Proxy.Example.Test|3128|192.0.2.44:3128|native",
        "egress-v2|00000000000000000000000000000001|http-proxy|proxy.test|0|192.0.2.44:3128|native",
        "egress-v2|00000000000000000000000000000001|http-proxy|user:password@proxy.test|3128|192.0.2.44:3128|native",
    ] {
        assert!(bad.parse::<EgressIdentity>().is_err(), "{bad}");
    }
}

/// bn-inr9: the v3 form records the ALPN offer; a v2 record reads back with
/// none, and the offer takes no part in route equality.
#[cfg(test)]
#[test]
fn egress_v3_records_the_alpn_offer_and_v2_reads_back_unrecorded() {
    use crate::flow::connection::UpstreamBackend;

    let generation =
        TransportGeneration::parse("00000000000000000000000000000001").expect("generation");
    let route = EgressIdentity::direct(generation, UpstreamBackend::Native);
    let earned = route.clone().with_alpn(AlpnOffer::H2Http1);
    assert_eq!(
        earned.to_string(),
        "egress-v3|00000000000000000000000000000001|direct|native|h2,http/1.1"
    );
    assert_eq!(earned.alpn(), Some(AlpnOffer::H2Http1));
    let old = "egress-v2|00000000000000000000000000000001|direct|native"
        .parse::<EgressIdentity>()
        .expect("an old record still reads");
    assert_eq!(old.alpn(), None);
    assert_eq!(old, route);
    assert!(old.same_route(&earned));
    assert_ne!(old, earned);
    assert!(!earned.same_route(&EgressIdentity::direct(
        generation,
        UpstreamBackend::Impersonate
    )));
    assert_eq!(
        AlpnOffer::H2Http1.protocols(),
        &[b"h2".as_slice(), b"http/1.1"]
    );
    assert_eq!(AlpnOffer::Http1.protocols(), &[b"http/1.1".as_slice()]);
}

#[cfg(test)]
#[test]
fn clearance_identity_strip_is_narrow_and_case_insensitive() {
    let mut headers = Headers::new();
    headers.push("Cookie", "sid=one; cf_clearance=marker");
    headers.push("USER-AGENT", "clearance-agent");
    headers.push("Sec-CH-UA", "hint");
    headers.push("sec-ch-ua-platform", "platform");
    headers.push("Sec-CH-UA2", "not-a-client-hint-family-member");
    headers.push("Accept", "text/plain");

    strip_clearance_identity(&mut headers);

    assert!(!headers.contains(b"cookie"));
    assert!(!headers.contains(b"user-agent"));
    assert!(!headers.contains(b"sec-ch-ua"));
    assert!(!headers.contains(b"sec-ch-ua-platform"));
    assert_eq!(
        headers.get(b"sec-ch-ua2"),
        Some(&b"not-a-client-hint-family-member"[..])
    );
    assert_eq!(headers.get(b"accept"), Some(&b"text/plain"[..]));
}

/// Why a session, or a part of one, was refused. Never carries a secret
/// value; a name is not secret and is quoted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// A session, secret or macro name is not valid.
    #[error("{what} name {name:?} is not valid: {why}")]
    BadName {
        /// `session`, `secret` or `macro`.
        what: &'static str,
        /// The name, cut to 64 characters.
        name: String,
        /// What is wrong.
        why: &'static str,
    },
    /// An extra header name is not an HTTP token, or is one a session may
    /// not set.
    #[error("extra header name {name:?} is not allowed: {why}")]
    BadHeaderName {
        /// The name, cut to 64 characters.
        name: String,
        /// What is wrong.
        why: &'static str,
    },
    /// An extra header value has CR, LF or NUL, or is too long.
    #[error("the value of extra header {name:?} is not allowed: {why}")]
    BadHeaderValue {
        /// The header name.
        name: String,
        /// What is wrong.
        why: &'static str,
    },
    /// A count or size bound was exceeded.
    #[error("{what} is over its bound of {bound}")]
    TooMany {
        /// What.
        what: &'static str,
        /// The bound.
        bound: usize,
    },
    /// A declared identity value (`[sessions.<name>] identity`, bn-28z2)
    /// is not usable: 3 to 256 bytes, no control character, a letter or
    /// digit, 5 digits when all digits. The value is never shown.
    #[error(
        "identity value {position} is not usable: 3 to 256 bytes with a letter or digit, no control character, at least 5 digits when it is a number"
    )]
    BadIdentity {
        /// Its position in the list, from 1.
        position: usize,
    },
    /// A CSRF token name, source or value is not valid.
    #[error("CSRF token {name:?} is not valid: {why}")]
    BadToken {
        /// The token name, cut to 64 characters.
        name: String,
        /// What is wrong.
        why: &'static str,
    },
    /// bn-3gsw1: a principal rule is not usable: its expression is
    /// refused for its kind, or the session declares no probe page.
    #[error("principal rule is not usable: {why}")]
    BadPrincipal {
        /// What is wrong.
        why: String,
    },
    /// bn-oy72: a probe URL is not one `sessions check` can send.
    #[error("probe URL {url:?} is not valid: {why}")]
    BadProbe {
        /// The URL, cut to 64 characters.
        url: String,
        /// What is wrong.
        why: &'static str,
    },
}

/// Longest probe URL ([`Session::probe`]), in bytes.
pub const MAX_PROBE_LEN: usize = 2048;

/// bn-oy72: checks a probe URL ([`Session::probe`]).
///
/// It is `http://` or `https://`, has a host and is at most [`MAX_PROBE_LEN`] bytes of visible ASCII,
/// no query and no fragment (a query can carry a value, and the probe is
/// declared in `config.toml`, which holds none).
///
/// # Errors
///
/// [`SessionError::BadProbe`] with what is wrong.
pub fn check_probe(url: &str) -> Result<(), SessionError> {
    let bad = |why| SessionError::BadProbe { url: cut(url), why };
    if url.len() > MAX_PROBE_LEN {
        return Err(bad("it is too long"));
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad("it holds a space, a control character or non-ASCII"));
    }
    let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return Err(bad("it must start with http:// or https://"));
    };
    if url.contains(['?', '#']) {
        return Err(bad("it must have no query and no fragment"));
    }
    let host = rest.split('/').next().unwrap_or_default();
    if host.is_empty() || host.contains('@') {
        return Err(bad("it must name a host and no user"));
    }
    Ok(())
}

/// `name` for a message: whole when it is 64 characters or fewer, so the
/// message's recorder sees all of it; longer, cut, or withheld whole when it
/// holds a URL or a secret format (bn-13yf: a cut must never split a
/// credential from what marks it).
fn cut(name: &str) -> String {
    crate::redact::cut_for_message(name, 64)
}

/// Checks a session, secret or macro name: 1 to [`MAX_NAME_LEN`] bytes of
/// ASCII letters, digits, `_` and `-`, starting with a letter or digit.
/// Names go into `{{secret:<session>.<name>}}` references, the filter
/// language (`session:<name>`) and shells, so no dot, space or quote.
fn check_name(what: &'static str, name: &str) -> Result<(), SessionError> {
    let bad = |why| SessionError::BadName {
        what,
        name: cut(name),
        why,
    };
    if name.is_empty() {
        return Err(bad("it is empty"));
    }
    if name.len() > MAX_NAME_LEN {
        return Err(bad("it is longer than 64 bytes"));
    }
    if !name.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(bad("it must start with a letter or digit"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad("it may hold ASCII letters, digits, `_` and `-` only"));
    }
    Ok(())
}

/// The name of a real session. Never `anon` (the pseudo-session,
/// [`SessionRef::Anon`]) and never `default` (the key `[sessions] default`
/// of config.toml), compared without case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionName(String);

impl SessionName {
    /// Checks and wraps a name.
    ///
    /// # Errors
    ///
    /// [`SessionError::BadName`] for a reserved or malformed name.
    pub fn new(name: &str) -> Result<Self, SessionError> {
        check_name("session", name)?;
        if name.eq_ignore_ascii_case(ANON)
            || name.eq_ignore_ascii_case("none")
            || name.eq_ignore_ascii_case("default")
        {
            return Err(SessionError::BadName {
                what: "session",
                name: cut(name),
                why: "`anon`, `none` and `default` are reserved",
            });
        }
        Ok(Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a `--session` argument names: a real session or `anon`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SessionRef {
    /// The reserved pseudo-session: strips `Cookie`, `Authorization` and
    /// the extra header names; has no row.
    Anon,
    /// A named session.
    Named(SessionName),
}

impl SessionRef {
    /// Reads `anon` (exactly) or a session name.
    ///
    /// # Errors
    ///
    /// [`SessionError::BadName`].
    pub fn parse(text: &str) -> Result<Self, SessionError> {
        if text == ANON {
            Ok(Self::Anon)
        } else {
            SessionName::new(text).map(Self::Named)
        }
    }

    /// The name as written (`anon` for [`Self::Anon`]).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Anon => ANON,
            Self::Named(name) => name.as_str(),
        }
    }
}

/// The name of a credential secret of a session (`password` in
/// `{{secret:alice.password}}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretName(String);

impl SecretName {
    /// Checks and wraps a name.
    ///
    /// # Errors
    ///
    /// [`SessionError::BadName`].
    pub fn new(name: &str) -> Result<Self, SessionError> {
        check_name("secret", name)?;
        Ok(Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The name of the macro a session logs in with (a file under
/// `.teapot/macros/`, bn-3k9g). Same rules as a session name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacroName(String);

impl MacroName {
    /// Checks and wraps a name.
    ///
    /// # Errors
    ///
    /// [`SessionError::BadName`].
    pub fn new(name: &str) -> Result<Self, SessionError> {
        check_name("macro", name)?;
        Ok(Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MacroName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A logged-out rule as declared (`[sessions.<name>] logged-out`): the
/// filter-language text. bn-2pcb (`logged_out.rs`) compiles and evaluates
/// it; here it is only text with a bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedOutRule(String);

impl LoggedOutRule {
    /// Wraps rule text.
    ///
    /// # Errors
    ///
    /// [`SessionError::TooMany`] when empty or over [`MAX_RULE_LEN`].
    pub fn new(text: &str) -> Result<Self, SessionError> {
        if text.trim().is_empty() || text.len() > MAX_RULE_LEN {
            return Err(SessionError::TooMany {
                what: "logged-out rule text (1 byte at least)",
                bound: MAX_RULE_LEN,
            });
        }
        Ok(Self(text.to_owned()))
    }

    /// The rule text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Checks an extra header name: an HTTP token (RFC 9110 `tchar`), and not
/// one the session may not set (`Cookie` is the jar's; the framing and
/// routing headers are the sender's).
///
/// # Errors
///
/// [`SessionError::BadHeaderName`].
pub fn check_header_name(name: &str) -> Result<(), SessionError> {
    const FORBIDDEN: [&str; 7] = [
        "cookie",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
    ];
    let bad = |why| SessionError::BadHeaderName {
        name: cut(name),
        why,
    };
    if name.is_empty() || name.len() > MAX_HEADER_NAME_LEN {
        return Err(bad("it must be 1 to 128 bytes"));
    }
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if !name.bytes().all(tchar) {
        return Err(bad("it is not an HTTP header name"));
    }
    if FORBIDDEN.iter().any(|f| name.eq_ignore_ascii_case(f)) {
        return Err(bad(
            "Cookie comes from the jar and Host, Content-Length, Transfer-Encoding, Connection, Upgrade and TE from the request",
        ));
    }
    Ok(())
}

/// An extra header a session adds to every request it sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraHeader {
    name: String,
    value: Secret,
}

impl ExtraHeader {
    /// Checks and builds a header.
    ///
    /// # Errors
    ///
    /// [`SessionError::BadHeaderName`] or [`SessionError::BadHeaderValue`]
    /// (CR, LF or NUL in the value, or longer than [`MAX_HEADER_VALUE_LEN`]).
    pub fn new(name: &str, value: Secret) -> Result<Self, SessionError> {
        check_header_name(name)?;
        let bad = |why| SessionError::BadHeaderValue {
            name: cut(name),
            why,
        };
        if value.len() > MAX_HEADER_VALUE_LEN {
            return Err(bad("it is longer than 8 KiB"));
        }
        if value
            .expose_secret()
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | 0))
        {
            return Err(bad("it has CR, LF or NUL"));
        }
        Ok(Self {
            name: name.to_owned(),
            value,
        })
    }

    /// The header name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value.
    #[must_use]
    pub const fn value(&self) -> &Secret {
        &self.value
    }
}

/// The latest value of one CSRF token and where it was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfToken {
    /// The value.
    pub value: Secret,
    /// Where it came from, as bn-1143 describes it (for example
    /// `form:csrf_token` or `cookie:XSRF-TOKEN`); no value.
    pub source: String,
    /// When it was seen.
    pub seen_at: OffsetDateTime,
    /// bn-1143: the page it was read from (no fragment, at most
    /// `csrf::MAX_URL_LEN` bytes; empty when unknown or longer): what a
    /// send fetches when it needs a fresh value.
    pub url: String,
    /// bn-1143: the value was handed to a send and no response gave it
    /// again since (every value is treated as single-use, `csrf.rs`).
    pub spent: bool,
}

/// CSRF tokens of a session: the latest value per token name (bn-1143
/// discovers and substitutes them, `csrf.rs`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CsrfState {
    tokens: BTreeMap<String, CsrfToken>,
}

impl CsrfState {
    /// No tokens.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tokens: BTreeMap::new(),
        }
    }

    /// The token named `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CsrfToken> {
        self.tokens.get(name)
    }

    /// Sets the latest value of `name`, replacing the previous one.
    ///
    /// # Errors
    ///
    /// [`SessionError::BadToken`] for an empty or long name or source, a
    /// value over [`MAX_TOKEN_LEN`]; [`SessionError::TooMany`] for a new
    /// name past [`MAX_CSRF_TOKENS`].
    pub fn set(&mut self, name: &str, token: CsrfToken) -> Result<(), SessionError> {
        let bad = |why| SessionError::BadToken {
            name: cut(name),
            why,
        };
        if name.is_empty() || name.len() > MAX_TOKEN_NAME_LEN {
            return Err(bad("the name must be 1 to 256 bytes"));
        }
        if token.source.len() > MAX_TOKEN_NAME_LEN {
            return Err(bad("the source is longer than 256 bytes"));
        }
        if token.url.len() > csrf::MAX_URL_LEN {
            return Err(bad("the source page URL is longer than 2 KiB"));
        }
        if token.value.len() > MAX_TOKEN_LEN {
            return Err(bad("the value is longer than 8 KiB"));
        }
        if !self.tokens.contains_key(name) && self.tokens.len() >= MAX_CSRF_TOKENS {
            return Err(SessionError::TooMany {
                what: "CSRF tokens per session",
                bound: MAX_CSRF_TOKENS,
            });
        }
        self.tokens.insert(name.to_owned(), token);
        Ok(())
    }

    /// Removes a token; true when it was there.
    pub fn remove(&mut self, name: &str) -> bool {
        self.tokens.remove(name).is_some()
    }

    /// The tokens by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &CsrfToken)> {
        self.tokens.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Number of tokens.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// True when there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
}

/// Whether a session sends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SessionState {
    /// Sends.
    #[default]
    Active,
    /// Refuses sends (`session-paused`) until resumed: logged out again
    /// straight after a login (bn-k64x), with the flows that showed it.
    Paused {
        /// Why, in words (no secret value).
        reason: String,
        /// The flows that showed it.
        evidence: Vec<FlowId>,
    },
}

impl SessionState {
    /// `active` or `paused`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused { .. } => "paused",
        }
    }

    /// A paused state, checked against [`MAX_REASON_LEN`] and
    /// [`MAX_EVIDENCE`].
    ///
    /// # Errors
    ///
    /// [`SessionError::TooMany`].
    pub fn paused(reason: &str, evidence: Vec<FlowId>) -> Result<Self, SessionError> {
        if reason.len() > MAX_REASON_LEN {
            return Err(SessionError::TooMany {
                what: "pause reason bytes",
                bound: MAX_REASON_LEN,
            });
        }
        if evidence.len() > MAX_EVIDENCE {
            return Err(SessionError::TooMany {
                what: "pause evidence flows",
                bound: MAX_EVIDENCE,
            });
        }
        Ok(Self::Paused {
            reason: reason.to_owned(),
            evidence,
        })
    }
}

/// A named identity (plan 9.3).
///
/// The live fields (`jar`, `headers` values, `origins`, `csrf`, `state`,
/// `login_generation`, times) are kept in `project.db`; `login`,
/// `logged_out`, `probe` and `principal` are declared in config.toml and filled in by the caller
/// that loads both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The name.
    pub name: SessionName,
    /// The cookie jar.
    pub jar: Jar,
    headers: Vec<ExtraHeader>,
    origins: Vec<OriginPattern>,
    /// The login macro (declared).
    pub login: Option<MacroName>,
    /// The logged-out rule (declared).
    pub logged_out: Option<LoggedOutRule>,
    /// bn-oy72: the page `sessions check` probes when given no URL
    /// (declared; `sessions capture` proposes it): an `http` or `https` URL
    /// with no query, checked by `teapot_store::config::sessions`.
    pub probe: Option<String>,
    /// bn-3gsw1: the rule that reads the logged-in principal from the
    /// probe page's answer (declared, `[sessions.<name>] principal`): the
    /// identity probe a blind scan sends right before and right after each
    /// send that carries a label (docs/oob.md, "Session drift").
    pub principal: Option<PrincipalRule>,
    /// CSRF tokens.
    pub csrf: CsrfState,
    /// Active or paused.
    pub state: SessionState,
    /// Logins run so far; concurrent senders that see logged-out wait on
    /// one login per generation (bn-k64x).
    pub login_generation: u64,
    /// When the session was created.
    pub created_at: OffsetDateTime,
    /// When its live state last changed.
    pub updated_at: OffsetDateTime,
    /// When it last sent, if ever.
    pub last_used_at: Option<OffsetDateTime>,
}

impl Session {
    /// A new, empty, active session.
    #[must_use]
    pub const fn new(name: SessionName, now: OffsetDateTime) -> Self {
        Self {
            name,
            jar: Jar::new(),
            headers: Vec::new(),
            origins: Vec::new(),
            login: None,
            logged_out: None,
            probe: None,
            principal: None,
            csrf: CsrfState::new(),
            state: SessionState::Active,
            login_generation: 0,
            created_at: now,
            updated_at: now,
            last_used_at: None,
        }
    }

    /// The extra headers, in the order they are sent.
    #[must_use]
    pub fn headers(&self) -> &[ExtraHeader] {
        &self.headers
    }

    /// Sets an extra header: replaces the value of a header with the same
    /// name (ASCII case-insensitive), else appends it.
    ///
    /// # Errors
    ///
    /// [`SessionError::TooMany`] past [`MAX_EXTRA_HEADERS`].
    pub fn set_header(&mut self, header: ExtraHeader) -> Result<(), SessionError> {
        if let Some(old) = self
            .headers
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case(&header.name))
        {
            *old = header;
            return Ok(());
        }
        if self.headers.len() >= MAX_EXTRA_HEADERS {
            return Err(SessionError::TooMany {
                what: "extra headers per session",
                bound: MAX_EXTRA_HEADERS,
            });
        }
        self.headers.push(header);
        Ok(())
    }

    /// Removes the extra header `name`; true when it was there.
    pub fn remove_header(&mut self, name: &str) -> bool {
        let before = self.headers.len();
        self.headers.retain(|h| !h.name.eq_ignore_ascii_case(name));
        before != self.headers.len()
    }

    /// True when the session refuses sends.
    #[must_use]
    pub const fn is_paused(&self) -> bool {
        matches!(self.state, SessionState::Paused { .. })
    }

    /// Where the session's headers, tokens and secrets may go (module doc,
    /// "Where credentials may go"). Empty: nowhere; cookies only.
    #[must_use]
    pub fn origins(&self) -> &[OriginPattern] {
        &self.origins
    }

    /// Sets the origins; duplicates are folded, order kept.
    ///
    /// # Errors
    ///
    /// [`SessionError::TooMany`] past [`MAX_ORIGINS`] distinct patterns.
    pub fn set_origins(&mut self, origins: Vec<OriginPattern>) -> Result<(), SessionError> {
        let mut kept: Vec<OriginPattern> = Vec::with_capacity(origins.len().min(MAX_ORIGINS));
        for origin in origins {
            if kept.contains(&origin) {
                continue;
            }
            if kept.len() >= MAX_ORIGINS {
                return Err(SessionError::TooMany {
                    what: "origins per session",
                    bound: MAX_ORIGINS,
                });
            }
            kept.push(origin);
        }
        self.origins = kept;
        Ok(())
    }

    /// The one question every sender asks before it puts this session's
    /// extra headers, CSRF tokens or `{{secret:...}}` / `{{session.header...}}`
    /// values on a request to `scheme://host:port` (host as on the wire,
    /// without the port): true only when an origin matches. Cookies do not
    /// ask; they follow cookie matching. False for a session with no
    /// origins; the caller reports [`ORIGIN_REFUSAL`].
    #[must_use]
    pub fn sends_credentials_to(&self, scheme: &str, host: &str, port: u16) -> bool {
        self.origins.iter().any(|o| o.matches(scheme, host, port))
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    /// Review cr-2htawl of bn-28z2 (round 21): a secret zeroes its bytes
    /// when it is dropped, and its clone is a value of its own.
    #[test]
    fn a_secret_is_zeroed_on_drop() {
        const fn zeroed_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroed_on_drop::<Secret>();
        let mut kept = Secret::new("token-value");
        let copy = kept.clone();
        zeroize::Zeroize::zeroize(&mut kept.0);
        assert!(kept.is_empty());
        assert_eq!(copy.expose_secret(), "token-value");
    }

    #[test]
    fn names() {
        for good in ["alice", "Admin-2", "u_1", "a"] {
            assert!(SessionName::new(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "anon",
            "ANON",
            "default",
            "-x",
            "_x",
            "a.b",
            "a b",
            "ü",
            &"x".repeat(65),
        ] {
            assert!(SessionName::new(bad).is_err(), "{bad}");
        }
        assert_eq!(SessionRef::parse("anon"), Ok(SessionRef::Anon));
        assert_eq!(SessionRef::parse("alice").expect("ok").as_str(), "alice");
        assert!(SecretName::new("password").is_ok());
        assert!(SecretName::new("pass.word").is_err());
    }

    #[test]
    fn secrets_never_print() {
        let marker = "MARKER-7f3a-secret";
        let mut session = Session::new(
            SessionName::new("alice").expect("name"),
            datetime!(2026-01-01 0:00 UTC),
        );
        session
            .set_header(
                ExtraHeader::new("Authorization", Secret::new(format!("Bearer {marker}")))
                    .expect("header"),
            )
            .expect("set");
        session
            .csrf
            .set(
                "csrf",
                CsrfToken {
                    value: Secret::new(marker),
                    source: "form:csrf".to_owned(),
                    seen_at: datetime!(2026-01-01 0:00 UTC),
                    url: String::new(),
                    spent: false,
                },
            )
            .expect("csrf");
        let request =
            crate::cookie::CookieRequest::new("https", b"app.example", b"/").expect("request");
        session
            .jar
            .set_cookie(
                format!("sid={marker}").as_bytes(),
                &request,
                datetime!(2026-01-01 0:00 UTC),
            )
            .expect("cookie");
        let shown = format!("{session:?} {session:#?}");
        assert!(!shown.contains(marker), "{shown}");
        assert!(shown.contains("Secret(<redacted>)"));
        // A bad header value is refused without the value in the error.
        let err =
            ExtraHeader::new("X-Key", Secret::new(format!("{marker}\r\n"))).expect_err("CRLF");
        assert!(!err.to_string().contains(marker));
        assert!(!format!("{err:?}").contains(marker));
    }

    #[test]
    fn credentials_go_only_to_the_origins() {
        let mut s = Session::new(
            SessionName::new("alice").expect("name"),
            datetime!(2026-01-01 0:00 UTC),
        );
        // No origins: nothing but cookies goes anywhere.
        assert!(!s.sends_credentials_to("https", "app.example.test", 443));
        let o = |t: &str| OriginPattern::parse(t).expect(t);
        s.set_origins(vec![
            o("https://app.example.test"),
            o("https://*.api.example.test"),
            o("https://app.example.test:443"),
        ])
        .expect("set");
        assert_eq!(s.origins().len(), 2, "duplicates folded");
        assert!(s.sends_credentials_to("https", "App.Example.Test.", 443));
        assert!(s.sends_credentials_to("https", "v1.api.example.test", 443));
        assert!(!s.sends_credentials_to("http", "app.example.test", 80));
        assert!(!s.sends_credentials_to("https", "evil.example", 443));
        assert!(!s.sends_credentials_to("https", "api.example.test", 443));
        let many: Vec<_> = (0..=MAX_ORIGINS)
            .map(|i| o(&format!("https://h{i}.example.test")))
            .collect();
        assert!(s.set_origins(many).is_err());
        assert_eq!(s.origins().len(), 2, "unchanged on error");
    }

    #[test]
    fn header_rules_and_bounds() {
        assert!(check_header_name("Cookie").is_err());
        assert!(check_header_name("host").is_err());
        assert!(check_header_name("X Y").is_err());
        assert!(check_header_name("X-Api-Key").is_ok());
        let mut session = Session::new(
            SessionName::new("bob").expect("name"),
            datetime!(2026-01-01 0:00 UTC),
        );
        for i in 0..MAX_EXTRA_HEADERS {
            session
                .set_header(ExtraHeader::new(&format!("X-{i}"), Secret::new("v")).expect("h"))
                .expect("fits");
        }
        // Replacing by name (any case) is not a new header.
        session
            .set_header(ExtraHeader::new("x-0", Secret::new("w")).expect("h"))
            .expect("replace");
        assert!(
            session
                .set_header(ExtraHeader::new("X-new", Secret::new("v")).expect("h"))
                .is_err()
        );
        assert!(session.remove_header("X-1"));
        assert!(SessionState::paused("r", vec![FlowId(1); MAX_EVIDENCE + 1]).is_err());
        assert!(LoggedOutRule::new("").is_err());
        assert!(LoggedOutRule::new("status:401").is_ok());
    }
}
