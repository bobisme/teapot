//! `Set-Cookie` parsing and a cookie jar (RFC 6265 section 5, as revised by
//! RFC 6265bis; plan 9.3).
//!
//! Parsing ([`parse_set_cookie`], 6265bis 5.6): Domain, Path, Expires,
//! Max-Age (wins over Expires whatever the order), Secure, `HttpOnly`,
//! `SameSite`; the last occurrence of an attribute wins; a bad attribute is
//! ignored, never an error for the cookie. Storing ([`Jar::set_cookie`],
//! 6265bis 5.7): host-only cookies, domain cookies, the `__Host-` and
//! `__Secure-` prefixes (case-insensitive), `SameSite=None` only with
//! Secure, a non-secure origin cannot set or shadow a Secure cookie,
//! overwrite by name + domain + host-only + path (keeping the creation
//! time), an expiry in the past deletes. Retrieval ([`Jar::cookie_header`],
//! 6265bis 5.8.3): domain match, path match, Secure only to a secure
//! origin, expiry, longer paths first then older cookies first.
//!
//! Time is passed in by the caller (core reads no clock), so expiry is
//! decided on the engine's injected clock.
//!
//! # Hostile input and bounds
//!
//! `Set-Cookie` values come from servers. Nothing here panics, and every
//! size and count is bounded:
//!
//! | Bound | Value | On excess |
//! |---|---|---|
//! | `Set-Cookie` line | [`MAX_SET_COOKIE_LEN`] (8 KiB) | the line is ignored |
//! | name + value | [`MAX_NAME_VALUE_LEN`] (4096 bytes, 6265bis) | the cookie is ignored |
//! | one attribute value | [`MAX_ATTRIBUTE_LEN`] (1024 bytes, 6265bis) | the attribute is ignored |
//! | expiry | [`MAX_EXPIRY`] (400 days ahead, 6265bis) | clamped |
//! | cookies per domain | [`MAX_COOKIES_PER_DOMAIN`] (180) | the least recently used of that domain is evicted |
//! | cookies per jar | [`MAX_COOKIES_PER_JAR`] (3000) | the least recently used is evicted |
//! | `Set-Cookie` lines read per response | [`MAX_SET_COOKIE_PER_RESPONSE`] (256) | the rest are ignored and counted |
//! | one `Cookie` header | [`MAX_COOKIE_HEADER_LEN`] (256 KiB) | lower-priority cookies are left out |
//!
//! Jars per project are bounded by sessions per project
//! (`crate::session::MAX_SESSIONS`).
//!
//! # Public suffixes
//!
//! A `Domain` attribute that names a public suffix (`co.uk`, `github.io`)
//! becomes host-only when it equals the request host, as in RFC 6265bis
//! 5.7. Otherwise it is refused. The same exact-host rule applies to IP
//! addresses and names under unlisted suffixes. Domain cookies can be set
//! and sent only within one registrable domain, including under a nested
//! private suffix. The reserved `.test` and `.example` namespaces support
//! domain cookies for local fixtures.
//!
//! # Secure origins
//!
//! `https` and `wss` are secure. As browsers do, a loopback host
//! (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`) is secure too, so a
//! Secure cookie from a local test server over plain HTTP is kept.
//!
//! # `SameSite` and `HttpOnly`
//!
//! Both are parsed and kept (the crawl browser gets them through CDP), but
//! they do not change what teapot sends: teapot's sends are its own
//! top-level requests through an HTTP API, so there is no cross-site context
//! and no script.
//!
//! Cookie values are [`Secret`]s: `Debug` shows no value, and the only way
//! to read one is [`Secret::expose_secret`]. Names are not secret.
//!
//! Owner: bn-39r3 (M4, notes/m4-layout.md).

mod date;
pub mod request_jar;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use time::{Duration, OffsetDateTime};
use url::Url;

use crate::flow::Headers;
use crate::names::canonical::{WireHost, canonicalize_authority, canonicalize_server_name};
use crate::names::public_suffix::{NoSite, legacy_domain_is_safe, registrable_domain};
pub use crate::session::Secret;

/// Longest `Set-Cookie` value read, in bytes; a longer one is ignored whole.
pub const MAX_SET_COOKIE_LEN: usize = 8 * 1024;
/// Longest name plus value of one cookie, in bytes (RFC 6265bis 5.6).
pub const MAX_NAME_VALUE_LEN: usize = 4096;
/// Longest attribute value, in bytes (RFC 6265bis 5.6).
pub const MAX_ATTRIBUTE_LEN: usize = 1024;
/// Most cookies in one jar.
pub const MAX_COOKIES_PER_JAR: usize = 3000;
/// Most cookies for one domain in one jar.
pub const MAX_COOKIES_PER_DOMAIN: usize = 180;
/// Most `Set-Cookie` header lines read from one response.
pub const MAX_SET_COOKIE_PER_RESPONSE: usize = 256;
/// Longest `Cookie` header built, in bytes.
pub const MAX_COOKIE_HEADER_LEN: usize = 256 * 1024;
/// Furthest expiry kept: 400 days after the time it was set (RFC 6265bis).
pub const MAX_EXPIRY: Duration = Duration::days(400);
/// Longest path kept, in bytes (a request path longer than this gives a
/// default path cut at the bound's last `/`).
pub const MAX_PATH_LEN: usize = 1024;

/// The `SameSite` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SameSite {
    /// Absent or an unknown value.
    #[default]
    Default,
    /// `SameSite=None` (only with Secure).
    None,
    /// `SameSite=Lax`.
    Lax,
    /// `SameSite=Strict`.
    Strict,
}

impl SameSite {
    /// The stable word: `default`, `none`, `lax`, `strict`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::None => "none",
            Self::Lax => "lax",
            Self::Strict => "strict",
        }
    }

    /// Reads [`Self::as_str`] back; `None` for any other word.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Some(match word {
            "default" => Self::Default,
            "none" => Self::None,
            "lax" => Self::Lax,
            "strict" => Self::Strict,
            _ => return None,
        })
    }
}

/// Why a `Set-Cookie` line stored nothing. Carries no part of the line, so
/// it can be logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum Ignored {
    /// Longer than [`MAX_SET_COOKIE_LEN`].
    #[error("the Set-Cookie value is longer than {MAX_SET_COOKIE_LEN} bytes")]
    TooLong,
    /// A control character other than horizontal tab.
    #[error("the Set-Cookie value has a control character")]
    ControlCharacter,
    /// Not UTF-8.
    #[error("the Set-Cookie value is not UTF-8")]
    NotUtf8,
    /// Both name and value are empty.
    #[error("the cookie has no name and no value")]
    Empty,
    /// Name plus value over [`MAX_NAME_VALUE_LEN`].
    #[error("the cookie's name and value are longer than {MAX_NAME_VALUE_LEN} bytes")]
    NameValueTooLong,
    /// No name, and a value that starts with a reserved prefix.
    #[error("a cookie with no name cannot start with __Secure- or __Host-")]
    NamelessPrefix,
    /// The request URL has no host a cookie can be kept for.
    #[error("the request has no host a cookie can be kept for")]
    BadRequestHost,
    /// The `Domain` attribute is not a host name.
    #[error("the Domain attribute is not a valid host name")]
    BadDomain,
    /// The `Domain` attribute is a public suffix.
    #[error("the Domain attribute is a public suffix")]
    PublicSuffix,
    /// The `Domain` attribute is under an unlisted suffix.
    #[error("the Domain attribute has an unlisted suffix")]
    UnlistedSuffix,
    /// The request host and the `Domain` attribute belong to different sites.
    #[error("the Domain attribute crosses a registrable domain boundary")]
    CrossSiteDomain,
    /// The request host does not domain-match the `Domain` attribute.
    #[error("the request host is not inside the Domain attribute")]
    DomainMismatch,
    /// Secure from a non-secure origin.
    #[error("a Secure cookie cannot be set from a non-secure origin")]
    SecureFromInsecure,
    /// `SameSite=None` without Secure.
    #[error("SameSite=None needs Secure")]
    SameSiteNoneInsecure,
    /// A non-secure origin tried to shadow a Secure cookie.
    #[error("a non-secure origin cannot overwrite or shadow a Secure cookie")]
    ShadowsSecure,
    /// The `__Secure-` prefix without Secure.
    #[error("a __Secure- cookie needs Secure")]
    SecurePrefix,
    /// The `__Host-` prefix without Secure, host-only and `Path=/`.
    #[error("a __Host- cookie needs Secure, no Domain and Path=/")]
    HostPrefix,
}

impl Ignored {
    /// A stable kebab-case word for JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLong => "too-long",
            Self::ControlCharacter => "control-character",
            Self::NotUtf8 => "not-utf8",
            Self::Empty => "empty",
            Self::NameValueTooLong => "name-value-too-long",
            Self::NamelessPrefix => "nameless-prefix",
            Self::BadRequestHost => "bad-request-host",
            Self::BadDomain => "bad-domain",
            Self::PublicSuffix => "public-suffix",
            Self::UnlistedSuffix => "unlisted-suffix",
            Self::CrossSiteDomain => "cross-site-domain",
            Self::DomainMismatch => "domain-mismatch",
            Self::SecureFromInsecure => "secure-from-insecure",
            Self::SameSiteNoneInsecure => "same-site-none-insecure",
            Self::ShadowsSecure => "shadows-secure",
            Self::SecurePrefix => "secure-prefix",
            Self::HostPrefix => "host-prefix",
        }
    }
}

/// One parsed `Set-Cookie` line, before it meets a request
/// ([`parse_set_cookie`]). The `Domain` and `Path` attributes are kept as
/// written (after the RFC's trimming); [`Jar::set_cookie`] judges them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCookie {
    /// The cookie name (may be empty).
    pub name: String,
    /// The value.
    pub value: Secret,
    /// The last valid `Expires`.
    pub expires: Option<OffsetDateTime>,
    /// The last valid `Max-Age`, in seconds (saturated).
    pub max_age: Option<i64>,
    /// The last non-empty `Domain`, without a leading dot, lower case.
    pub domain: Option<String>,
    /// The last `Path`, when it starts with `/`.
    pub path: Option<String>,
    /// A `Path` attribute was present (even an invalid one).
    pub has_path_attribute: bool,
    /// `Secure` was present.
    pub secure: bool,
    /// `HttpOnly` was present.
    pub http_only: bool,
    /// The last `SameSite`.
    pub same_site: SameSite,
}

/// A cookie in a jar (RFC 6265bis 5.7 storage model).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    /// The name (may be empty).
    pub name: String,
    /// The value.
    pub value: Secret,
    /// The canonical host (host-only) or domain it belongs to: a lower-case
    /// ASCII name with no leading dot, or an IP address.
    pub domain: String,
    /// Sent only to exactly [`Self::domain`].
    pub host_only: bool,
    /// The canonical request host that supplied a Domain cookie. Host-only
    /// cookies and jars saved before this field was recorded have no value.
    pub setting_host: Option<String>,
    /// The path; starts with `/`.
    pub path: String,
    /// When it expires; `None` for a session cookie (kept until the jar is
    /// cleared).
    pub expires: Option<OffsetDateTime>,
    /// Sent only to secure origins.
    pub secure: bool,
    /// `HttpOnly`.
    pub http_only: bool,
    /// `SameSite`.
    pub same_site: SameSite,
    /// When first stored (kept across overwrites).
    pub created_at: OffsetDateTime,
    /// When last stored or sent.
    pub last_access_at: OffsetDateTime,
}

impl Cookie {
    /// True when the cookie has expired at `now`.
    #[must_use]
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires.is_some_and(|at| at <= now)
    }

    /// True when the cookie would be sent with `request`.
    #[must_use]
    pub fn matches(&self, request: &CookieRequest, now: OffsetDateTime) -> bool {
        self.reaches(request) && !self.is_expired(now)
    }

    /// True when `request` is in the cookie's scope (domain, path,
    /// `Secure`), whether or not it has expired: where a deletion of it
    /// takes effect. [`Self::matches`] is this and unexpired.
    #[must_use]
    pub fn reaches(&self, request: &CookieRequest) -> bool {
        let host_ok = if self.host_only {
            request.host == self.domain
        } else {
            domain_cookie_matches(&request.host, request.host_is_ip, &self.domain)
        };
        host_ok && path_match(&request.path, &self.path) && (!self.secure || request.secure)
    }

    /// Checks the bounds and shape a stored cookie must have, for a jar
    /// read back from storage (which is owner data, but checked anyway).
    fn is_well_formed(&self) -> bool {
        self.name.len() + self.value.expose_secret().len() <= MAX_NAME_VALUE_LEN
            && !(self.name.is_empty() && self.value.expose_secret().is_empty())
            && !self.domain.is_empty()
            && self.domain.len() <= 255
            && self.path.starts_with('/')
            && self.path.len() <= MAX_PATH_LEN
            && !has_ctl(self.name.as_bytes())
            && !has_ctl(self.value.expose_secret().as_bytes())
            && !self.name.contains(['=', ';'])
            && !self.value.expose_secret().contains(';')
    }

    fn has_safe_scope(&self) -> bool {
        if self.host_only {
            return true;
        }
        if !is_canonical_dns_name(&self.domain) {
            return false;
        }
        self.setting_host.as_deref().map_or_else(
            || legacy_domain_is_safe(&self.domain),
            |host| is_canonical_dns_name(host) && domain_cookie_matches(host, false, &self.domain),
        )
    }
}

/// The parts of a request a jar needs: is the origin secure, the canonical
/// host, the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieRequest {
    secure: bool,
    host: String,
    host_is_ip: bool,
    path: String,
}

impl CookieRequest {
    /// From a scheme (`http`, `https`, `ws`, `wss`), an authority as on the
    /// wire (`host`, `host:port`, `[v6]:port`) and the path (query and
    /// fragment are cut off). A loopback host counts as secure.
    ///
    /// # Errors
    ///
    /// [`Ignored::BadRequestHost`] when the authority is not a host name or
    /// address.
    pub fn new(scheme: &str, authority: &[u8], path: &[u8]) -> Result<Self, Ignored> {
        let host = canonicalize_authority(authority).map_err(|_| Ignored::BadRequestHost)?;
        let path = path
            .split(|&b| b == b'?' || b == b'#')
            .next()
            .unwrap_or_default();
        Ok(Self::from_parts(scheme, &host, path))
    }

    /// From a URL.
    ///
    /// # Errors
    ///
    /// [`Ignored::BadRequestHost`] when the URL has no usable host.
    pub fn from_url(url: &Url) -> Result<Self, Ignored> {
        let authority = url.host_str().ok_or(Ignored::BadRequestHost)?;
        let host =
            canonicalize_authority(authority.as_bytes()).map_err(|_| Ignored::BadRequestHost)?;
        Ok(Self::from_parts(url.scheme(), &host, url.path().as_bytes()))
    }

    fn from_parts(scheme: &str, host: &WireHost, path: &[u8]) -> Self {
        let (host, host_is_ip, loopback) = match host {
            WireHost::Name(name) => {
                let name = name.as_str();
                let loopback = name == "localhost" || name.ends_with(".localhost");
                (name.to_owned(), false, loopback)
            }
            WireHost::Address(ip) => (ip_text(*ip), true, ip.to_canonical().is_loopback()),
        };
        let secure =
            scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") || loopback;
        let path = String::from_utf8_lossy(path).into_owned();
        Self {
            secure,
            host,
            host_is_ip,
            path,
        }
    }

    /// The canonical host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// True for a secure origin.
    #[must_use]
    pub const fn is_secure(&self) -> bool {
        self.secure
    }

    /// The request path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// An address as a cookie domain: IPv4 dotted, IPv6 in brackets (as in a
/// URL), IPv4-mapped IPv6 as its IPv4 form.
fn ip_text(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| format!("[{v6}]"), |v4| v4.to_string()),
    }
}

/// RFC 6265bis 5.1.3 domain match: identical, or `domain` is a suffix of a
/// host name after a dot. An IP address matches only itself.
#[must_use]
pub fn domain_match(host: &str, host_is_ip: bool, domain: &str) -> bool {
    if host.eq_ignore_ascii_case(domain) {
        return true;
    }
    if host_is_ip || domain.is_empty() || host.len() <= domain.len() {
        return false;
    }
    let cut = host.len() - domain.len();
    host.is_char_boundary(cut)
        && host[cut..].eq_ignore_ascii_case(domain)
        && host.as_bytes()[cut - 1] == b'.'
}

fn domain_cookie_matches(host: &str, host_is_ip: bool, domain: &str) -> bool {
    !host_is_ip
        && domain_match(host, false, domain)
        && registrable_domain(domain).is_ok_and(|site| registrable_domain(host) == Ok(site))
}

fn is_canonical_dns_name(text: &str) -> bool {
    matches!(canonicalize_server_name(text.as_bytes()), Ok(WireHost::Name(name)) if name.as_str() == text)
}

/// RFC 6265bis 5.1.4 path match.
#[must_use]
pub fn path_match(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    request_path.starts_with(cookie_path)
        && (cookie_path.ends_with('/')
            || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/'))
}

/// RFC 6265bis 5.1.4 default path of a request path: up to, not including,
/// the last `/`; `/` when there is no second `/`. At most [`MAX_PATH_LEN`]
/// bytes.
#[must_use]
pub fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".to_owned();
    }
    let mut cut = request_path.len().min(MAX_PATH_LEN);
    while !request_path.is_char_boundary(cut) {
        cut -= 1;
    }
    let head = &request_path[..cut];
    match head.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(last) => head[..last].to_owned(),
    }
}

/// CTL characters other than horizontal tab (RFC 6265bis 5.6 step 1).
fn has_ctl(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| matches!(b, 0x00..=0x08 | 0x0A..=0x1F | 0x7F))
}

/// Trims SP and HTAB.
fn trim_wsp(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Parses one `Set-Cookie` header value (RFC 6265bis 5.6). Never panics.
///
/// # Errors
///
/// [`Ignored`] when the whole line is ignored: too long, a control
/// character, not UTF-8, no name and no value, name plus value too long, or
/// no name with a reserved prefix. A bad attribute only drops that
/// attribute.
pub fn parse_set_cookie(line: &[u8]) -> Result<SetCookie, Ignored> {
    if line.len() > MAX_SET_COOKIE_LEN {
        return Err(Ignored::TooLong);
    }
    if has_ctl(line) {
        return Err(Ignored::ControlCharacter);
    }
    let line = std::str::from_utf8(line).map_err(|_| Ignored::NotUtf8)?;
    let (pair, attributes) = line.split_once(';').unwrap_or((line, ""));
    let (name, value) = pair.split_once('=').unwrap_or(("", pair));
    let (name, value) = (trim_wsp(name), trim_wsp(value));
    if name.len() + value.len() > MAX_NAME_VALUE_LEN {
        return Err(Ignored::NameValueTooLong);
    }
    if name.is_empty() && value.is_empty() {
        return Err(Ignored::Empty);
    }
    if name.is_empty()
        && (starts_with_ignore_case(value, "__Secure-")
            || starts_with_ignore_case(value, "__Host-"))
    {
        return Err(Ignored::NamelessPrefix);
    }
    let mut parsed = SetCookie {
        name: name.to_owned(),
        value: Secret::new(value),
        expires: None,
        max_age: None,
        domain: None,
        path: None,
        has_path_attribute: false,
        secure: false,
        http_only: false,
        same_site: SameSite::Default,
    };
    if !attributes.is_empty() {
        for av in attributes.split(';') {
            apply_attribute(&mut parsed, av);
        }
    }
    Ok(parsed)
}

/// One `cookie-av` (RFC 6265bis 5.6.1 to 5.6.7). Unknown or bad: ignored.
fn apply_attribute(parsed: &mut SetCookie, av: &str) {
    let (key, value) = av.split_once('=').unwrap_or((av, ""));
    let (key, value) = (trim_wsp(key), trim_wsp(value));
    if value.len() > MAX_ATTRIBUTE_LEN {
        return;
    }
    if key.eq_ignore_ascii_case("expires") {
        if let Some(at) = date::parse(value.as_bytes()) {
            parsed.expires = Some(at);
        }
    } else if key.eq_ignore_ascii_case("max-age") {
        if let Some(seconds) = parse_max_age(value) {
            parsed.max_age = Some(seconds);
        }
    } else if key.eq_ignore_ascii_case("domain") {
        if !value.is_empty() {
            let value = value.strip_prefix('.').unwrap_or(value);
            parsed.domain = Some(value.to_ascii_lowercase());
        }
    } else if key.eq_ignore_ascii_case("path") {
        parsed.has_path_attribute = true;
        parsed.path = value.starts_with('/').then(|| value.to_owned());
    } else if key.eq_ignore_ascii_case("secure") {
        parsed.secure = true;
    } else if key.eq_ignore_ascii_case("httponly") {
        parsed.http_only = true;
    } else if key.eq_ignore_ascii_case("samesite") {
        parsed.same_site = if value.eq_ignore_ascii_case("none") {
            SameSite::None
        } else if value.eq_ignore_ascii_case("strict") {
            SameSite::Strict
        } else if value.eq_ignore_ascii_case("lax") {
            SameSite::Lax
        } else {
            SameSite::Default
        };
    }
}

/// `Max-Age`: an optional `-` then digits; saturates instead of overflowing.
fn parse_max_age(value: &str) -> Option<i64> {
    let (negative, digits) = value
        .strip_prefix('-')
        .map_or((false, value), |rest| (true, rest));
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let magnitude = digits.bytes().fold(0i64, |acc, b| {
        acc.saturating_mul(10).saturating_add(i64::from(b - b'0'))
    });
    Some(if negative { -magnitude } else { magnitude })
}

/// What [`Jar::set_cookie`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stored {
    /// A new cookie was added.
    Added,
    /// A cookie with the same name, domain, host-only flag and path was
    /// replaced.
    Replaced,
    /// The cookie had expired: the matching cookie, if any, was removed
    /// (`true`) or there was none (`false`).
    Deleted(bool),
}

/// What [`Jar::learn`] did with one response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LearnReport {
    /// Cookies added or replaced.
    pub stored: usize,
    /// Cookies deleted by an expiry in the past.
    pub deleted: usize,
    /// Lines ignored, each with why (no part of the line).
    pub ignored: Vec<Ignored>,
    /// Lines beyond [`MAX_SET_COOKIE_PER_RESPONSE`], not read.
    pub skipped: usize,
}

/// A jar would be over a bound or hold a malformed cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JarError {
    /// More than [`MAX_COOKIES_PER_JAR`] cookies.
    #[error("a jar holds at most {MAX_COOKIES_PER_JAR} cookies")]
    TooMany,
    /// More than [`MAX_COOKIES_PER_DOMAIN`] cookies for one domain.
    #[error("a jar holds at most {MAX_COOKIES_PER_DOMAIN} cookies per domain")]
    TooManyForDomain,
    /// A cookie breaks a bound or has no domain or a path not starting
    /// with `/` (cookie number `0`, from zero).
    #[error("cookie {0} in the jar is malformed")]
    Malformed(usize),
    /// Two cookies with the same name, domain, host-only flag and path.
    #[error("cookie {0} in the jar duplicates an earlier one")]
    Duplicate(usize),
}

/// A cookie jar: the cookies of one session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Jar {
    cookies: Vec<Cookie>,
}

impl Jar {
    /// An empty jar.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cookies: Vec::new(),
        }
    }

    /// A jar read back from storage. Discards domain cookies whose scope
    /// is unsafe under the bundled list, including legacy cookies whose
    /// setting host could have been in a different registrable domain.
    ///
    /// # Errors
    ///
    /// [`JarError`] when a bound is broken, a cookie is malformed or two
    /// cookies have the same identity.
    pub fn from_cookies(mut cookies: Vec<Cookie>) -> Result<Self, JarError> {
        if cookies.len() > MAX_COOKIES_PER_JAR {
            return Err(JarError::TooMany);
        }
        for (index, cookie) in cookies.iter().enumerate() {
            if !cookie.is_well_formed() {
                return Err(JarError::Malformed(index));
            }
            if cookies[..index].iter().any(|c| same_identity(c, cookie)) {
                return Err(JarError::Duplicate(index));
            }
            if cookies.iter().filter(|c| c.domain == cookie.domain).count() > MAX_COOKIES_PER_DOMAIN
            {
                return Err(JarError::TooManyForDomain);
            }
        }
        cookies.retain(Cookie::has_safe_scope);
        Ok(Self { cookies })
    }

    /// Number of cookies (expired ones not yet removed included).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.cookies.len()
    }

    /// True when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// The cookies, in storage order.
    pub fn iter(&self) -> std::slice::Iter<'_, Cookie> {
        self.cookies.iter()
    }
}

impl<'a> IntoIterator for &'a Jar {
    type Item = &'a Cookie;
    type IntoIter = std::slice::Iter<'a, Cookie>;

    fn into_iter(self) -> Self::IntoIter {
        self.cookies.iter()
    }
}

impl Jar {
    /// Removes every cookie.
    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Removes cookies expired at `now`; returns how many.
    pub fn remove_expired(&mut self, now: OffsetDateTime) -> usize {
        let before = self.cookies.len();
        self.cookies.retain(|c| !c.is_expired(now));
        before - self.cookies.len()
    }

    /// Removes the cookie with this name, domain and path (either host-only
    /// flag); returns how many were removed.
    pub fn remove(&mut self, name: &str, domain: &str, path: &str) -> usize {
        let before = self.cookies.len();
        self.cookies
            .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
        before - self.cookies.len()
    }

    /// Stores one `Set-Cookie` header value received for `request` at `now`
    /// (RFC 6265bis 5.7).
    ///
    /// # Errors
    ///
    /// [`Ignored`] when the cookie is not stored; the jar is then unchanged.
    pub fn set_cookie(
        &mut self,
        line: &[u8],
        request: &CookieRequest,
        now: OffsetDateTime,
    ) -> Result<Stored, Ignored> {
        let parsed = parse_set_cookie(line)?;
        self.store(parsed, request, now)
    }

    /// Stores an already parsed cookie (RFC 6265bis 5.7).
    ///
    /// # Errors
    ///
    /// As [`Self::set_cookie`].
    pub fn store(
        &mut self,
        parsed: SetCookie,
        request: &CookieRequest,
        now: OffsetDateTime,
    ) -> Result<Stored, Ignored> {
        self.remove_expired(now);
        let cookie = self.admit(parsed, request, now)?;
        Ok(self.place(cookie, now))
    }

    /// The cookie `parsed` would be, received for `request` at `now`, when
    /// the jar would store it (RFC 6265bis 5.7 steps up to the store): its
    /// domain, path, expiry and flags. An expired one is a deletion.
    fn admit(
        &self,
        parsed: SetCookie,
        request: &CookieRequest,
        now: OffsetDateTime,
    ) -> Result<Cookie, Ignored> {
        let expires = expiry(&parsed, now);
        let (domain, host_only) = cookie_domain(parsed.domain.as_deref(), request)?;
        let path = parsed
            .path
            .filter(|p| p.len() <= MAX_PATH_LEN)
            .unwrap_or_else(|| default_path(&request.path));
        if parsed.secure && !request.secure {
            return Err(Ignored::SecureFromInsecure);
        }
        if parsed.same_site == SameSite::None && !parsed.secure {
            return Err(Ignored::SameSiteNoneInsecure);
        }
        if starts_with_ignore_case(&parsed.name, "__Secure-") && !parsed.secure {
            return Err(Ignored::SecurePrefix);
        }
        if starts_with_ignore_case(&parsed.name, "__Host-")
            && !(parsed.secure && host_only && parsed.has_path_attribute && path == "/")
        {
            return Err(Ignored::HostPrefix);
        }
        let cookie = Cookie {
            name: parsed.name,
            value: parsed.value,
            domain,
            host_only,
            setting_host: (!host_only).then(|| request.host.clone()),
            path,
            expires,
            secure: parsed.secure,
            http_only: parsed.http_only,
            same_site: parsed.same_site,
            created_at: now,
            last_access_at: now,
        };
        // Leave Secure cookies alone (6265bis 5.7 step 16): an insecure
        // origin cannot replace or shadow one.
        if !cookie.secure
            && !request.secure
            && self.cookies.iter().any(|old| {
                old.secure
                    && old.name == cookie.name
                    && (domain_match(&cookie.domain, false, &old.domain)
                        || domain_match(&old.domain, false, &cookie.domain))
                    && path_match(&cookie.path, &old.path)
            })
        {
            return Err(Ignored::ShadowsSecure);
        }
        Ok(cookie)
    }

    /// Puts an admitted `cookie` in the jar: a deletion when it has expired
    /// at `now`, else an add or a replacement, then the bounds.
    fn place(&mut self, cookie: Cookie, now: OffsetDateTime) -> Stored {
        self.place_keeping(cookie, now, &|_| false)
    }

    /// [`Self::place`], where the cookies `kept` names are neither counted
    /// against the bounds nor evicted (`request_jar`: a request's own).
    fn place_keeping(
        &mut self,
        cookie: Cookie,
        now: OffsetDateTime,
        kept: &dyn Fn(&Cookie) -> bool,
    ) -> Stored {
        let old = self
            .cookies
            .iter()
            .position(|old| same_identity(old, &cookie));
        if cookie.is_expired(now) {
            if let Some(index) = old {
                self.cookies.remove(index);
            }
            return Stored::Deleted(old.is_some());
        }
        if let Some(index) = old {
            let created_at = self.cookies[index].created_at;
            self.cookies[index] = Cookie {
                created_at,
                ..cookie
            };
            return Stored::Replaced;
        }
        let domain = cookie.domain.clone();
        self.cookies.push(cookie);
        self.evict(&domain, kept);
        Stored::Added
    }

    /// Keeps the jar inside its bounds after an insert: the least recently
    /// used cookie of `domain`, then of the whole jar, goes first (ties: the
    /// older, then the earlier stored).
    fn evict(&mut self, domain: &str, kept: &dyn Fn(&Cookie) -> bool) {
        let oldest = |cookies: &[Cookie], only: Option<&str>| {
            cookies
                .iter()
                .enumerate()
                .filter(|(_, c)| !kept(c) && only.is_none_or(|d| c.domain == d))
                .min_by_key(|(i, c)| (c.last_access_at, c.created_at, *i))
                .map(|(i, _)| i)
        };
        while self
            .cookies
            .iter()
            .filter(|c| !kept(c) && c.domain == domain)
            .count()
            > MAX_COOKIES_PER_DOMAIN
        {
            let Some(index) = oldest(&self.cookies, Some(domain)) else {
                break;
            };
            self.cookies.remove(index);
        }
        while self.cookies.iter().filter(|c| !kept(c)).count() > MAX_COOKIES_PER_JAR {
            let Some(index) = oldest(&self.cookies, None) else {
                break;
            };
            self.cookies.remove(index);
        }
    }

    /// Stores every `Set-Cookie` of a response to `request` (at most
    /// [`MAX_SET_COOKIE_PER_RESPONSE`]).
    pub fn learn(
        &mut self,
        response_headers: &Headers,
        request: &CookieRequest,
        now: OffsetDateTime,
    ) -> LearnReport {
        let mut report = LearnReport::default();
        for (index, line) in response_headers.get_all(b"set-cookie").enumerate() {
            if index >= MAX_SET_COOKIE_PER_RESPONSE {
                report.skipped += 1;
                continue;
            }
            match self.set_cookie(line, request, now) {
                Ok(Stored::Added | Stored::Replaced) => report.stored += 1,
                Ok(Stored::Deleted(_)) => report.deleted += 1,
                Err(why) => report.ignored.push(why),
            }
        }
        report
    }

    /// The cookies to send with `request` at `now`, in `Cookie` header order
    /// (longer paths first, then older first). Does not touch access times.
    #[must_use]
    pub fn matching(&self, request: &CookieRequest, now: OffsetDateTime) -> Vec<&Cookie> {
        let mut found: Vec<(usize, &Cookie)> = self
            .cookies
            .iter()
            .enumerate()
            .filter(|(_, c)| c.matches(request, now))
            .collect();
        found.sort_by(|(ia, a), (ib, b)| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then(a.created_at.cmp(&b.created_at))
                .then(ia.cmp(ib))
        });
        found.into_iter().map(|(_, c)| c).collect()
    }

    /// The `Cookie` header value for `request` at `now`, or `None` when no
    /// cookie matches. Removes expired cookies and marks the sent ones as
    /// accessed. At most [`MAX_COOKIE_HEADER_LEN`] bytes: a cookie that
    /// would go over is left out.
    pub fn cookie_header_for(
        &mut self,
        request: &CookieRequest,
        now: OffsetDateTime,
    ) -> Option<Secret> {
        self.remove_expired(now);
        let mut order: Vec<usize> = (0..self.cookies.len())
            .filter(|&i| self.cookies[i].matches(request, now))
            .collect();
        order.sort_by(|&ia, &ib| {
            let (a, b) = (&self.cookies[ia], &self.cookies[ib]);
            b.path
                .len()
                .cmp(&a.path.len())
                .then(a.created_at.cmp(&b.created_at))
                .then(ia.cmp(&ib))
        });
        let mut header = String::new();
        for index in order {
            let cookie = &mut self.cookies[index];
            let value = cookie.value.expose_secret();
            let extra = if header.is_empty() { 0 } else { 2 }
                + cookie.name.len()
                + usize::from(!cookie.name.is_empty())
                + value.len();
            if header.len() + extra > MAX_COOKIE_HEADER_LEN {
                continue;
            }
            if !header.is_empty() {
                header.push_str("; ");
            }
            if !cookie.name.is_empty() {
                header.push_str(&cookie.name);
                header.push('=');
            }
            header.push_str(value);
            cookie.last_access_at = now;
        }
        (!header.is_empty()).then(|| Secret::new(header))
    }

    /// [`Self::cookie_header_for`] for a URL; `None` also when the URL has
    /// no usable host.
    pub fn cookie_header(&mut self, url: &Url, now: OffsetDateTime) -> Option<Secret> {
        let request = CookieRequest::from_url(url).ok()?;
        self.cookie_header_for(&request, now)
    }
}

/// RFC 6265bis 5.7: same name, domain, host-only flag and path.
fn same_identity(a: &Cookie, b: &Cookie) -> bool {
    a.name == b.name && a.domain == b.domain && a.host_only == b.host_only && a.path == b.path
}

/// Expiry from `Max-Age` (which wins), else `Expires`, clamped to
/// [`MAX_EXPIRY`] after `now`. A `Max-Age` of zero or less is already
/// expired.
fn expiry(parsed: &SetCookie, now: OffsetDateTime) -> Option<OffsetDateTime> {
    let latest = now.saturating_add(MAX_EXPIRY);
    if let Some(seconds) = parsed.max_age {
        if seconds <= 0 {
            return Some(OffsetDateTime::UNIX_EPOCH.min(now));
        }
        return Some(now.saturating_add(Duration::seconds(seconds)).min(latest));
    }
    parsed.expires.map(|at| at.min(latest))
}

/// The cookie's domain and host-only flag (RFC 6265bis 5.7 steps 4 to 6,
/// public suffixes as in the module doc).
fn cookie_domain(
    attribute: Option<&str>,
    request: &CookieRequest,
) -> Result<(String, bool), Ignored> {
    let Some(attribute) = attribute else {
        return Ok((request.host.clone(), true));
    };
    let wire = if attribute.starts_with('[') && attribute.ends_with(']') {
        canonicalize_authority(attribute.as_bytes())
    } else {
        canonicalize_server_name(attribute.as_bytes())
    };
    let name = match wire.map_err(|_| Ignored::BadDomain)? {
        WireHost::Name(name) => name,
        WireHost::Address(ip) => {
            let domain = ip_text(ip);
            return if domain == request.host {
                Ok((domain, true))
            } else {
                Err(Ignored::DomainMismatch)
            };
        }
    };
    let domain = name.as_str();
    let site = match registrable_domain(domain) {
        Ok(site) => site,
        Err(NoSite::PublicSuffix) if domain != request.host => return Err(Ignored::PublicSuffix),
        Err(_) if domain == request.host => return Ok((domain.to_owned(), true)),
        Err(NoSite::UnlistedSuffix) if domain_match(&request.host, request.host_is_ip, domain) => {
            return Err(Ignored::UnlistedSuffix);
        }
        Err(_) => return Err(Ignored::DomainMismatch),
    };
    if !domain_match(&request.host, request.host_is_ip, domain) {
        return Err(Ignored::DomainMismatch);
    }
    if registrable_domain(&request.host) != Ok(site) {
        return Err(Ignored::CrossSiteDomain);
    }
    Ok((domain.to_owned(), false))
}
