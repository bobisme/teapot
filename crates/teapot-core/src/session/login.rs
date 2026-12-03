//! Login recognition.
//!
//! Plan 4, 9.3: a POST with a password-like field, a form or JSON body with
//! user and password fields, or a response that sets a new session-like
//! cookie or returns a bearer token (`token`, `access_token`). `sessions
//! capture` (bn-17hn) and the advice on `flows show` use it. Pure: no I/O,
//! no clock; [`recognise`] never panics and does bounded work on any bytes.
//!
//! # What counts as a login
//!
//! The request's fields are its query, form, JSON and multipart parameters
//! as `crate::shape` lists them (decoded, at most `shape::MAX_PARAMS`, bodies
//! read up to `shape::MAX_BODY`). Each field gets a [`Role`] from its name
//! alone (a JSON field by its last key), compared lower case with letters and
//! digits only (`crate::correlate::value::normalize`):
//!
//! | Role | A name that |
//! |---|---|
//! | [`Role::Password`] | contains `pass` (not `passport`) or `pwd`, or is `pin` or `passcode` |
//! | [`Role::User`] | contains `user`, `login` or `email`, or is `uid`, `mail`, `account` or `acct` |
//! | [`Role::AntiForgery`] | contains `csrf`, `xsrf`, `nonce` or `authenticity` |
//! | [`Role::Credential`] | looks like a credential (`crate::correlate::value::is_credential_name`: `token`, `secret`, `otp`, `apikey`, ...) and is none of the above |
//! | [`Role::Other`] | anything else |
//!
//! Then, in order:
//!
//! 1. Password fields with two or more different names (`password` and
//!    `password_confirm`, `old_password` and `new_password`): **not** a
//!    login. That is a sign-up or a password change, and replaying it as a
//!    login would change state.
//! 2. One password field name (it may occur more than once): a login,
//!    [`Signal::PasswordField`], and [`Signal::UserAndPassword`] when a user
//!    field is there too. This holds for any method: a `GET` with a
//!    password in its query is a credential on the wire, so it is recognised
//!    and flagged [`Flag::CredentialInUrl`] (as is a password in the query
//!    of a `POST`).
//! 3. No password field: a login only when the request has a
//!    [`Role::Credential`] field (a one-time code, a client secret) **and**
//!    the response sets a new session-like cookie or returns a bearer token
//!    ([`Signal::SessionCookie`], [`Signal::BearerToken`]). A response signal
//!    alone is not enough: a first visit that sets `PHPSESSID`, or a sign-up
//!    with only a name and an e-mail that logs the new user in, is not a
//!    login form to replay.
//!
//! A session-like cookie is a `Set-Cookie` (at most [`MAX_SET_COOKIES`]
//! read) whose name contains `sess`, `sid`, `auth`, `token`, `jwt` or
//! `remember`, whose value is not empty, that does not delete it
//! (`Max-Age` of 0 or less), and whose value differs from the one the
//! request sent under that name. A bearer token is a non-empty string leaf
//! of a JSON response named `access_token`, `token`, `id_token`,
//! `auth_token`, `bearer_token` or `jwt` (compared as above), found within
//! [`MAX_JSON_DEPTH`] levels and [`MAX_JSON_NODES`] values of a body of at
//! most [`MAX_RESPONSE_BODY`] bytes; the first in document order wins and
//! [`Login::bearer`] is its RFC 6901 pointer.
//!
//! # Flags
//!
//! A recognised login can carry [`Flag`]s: a credential in the URL, a
//! password field sent more than once under one name (the macro sends the
//! first value once), parameters cut by a bound, a refused or missing
//! response. They are reported, never used to drop the login.
//!
//! # A bearer token on a request
//!
//! bn-oy72: [`bearer_token`] finds the token a request sends in
//! `Authorization: Bearer <token>`, so a token an app already holds (no
//! login seen) can be offered as a header session. It is shown only as its
//! [`fingerprint`].
//!
//! # No values
//!
//! [`Login`] names fields by location, name and occurrence and never holds
//! a value: whoever stores a value reads it from the request itself, at the
//! one place it goes into `session_secrets`. Names are not secret.
//!
//! Owner: bn-17hn (M4, notes/m4-layout.md).

use crate::cookie::parse_set_cookie;
use crate::correlate::value::{is_credential_name, normalize};
use crate::flow::Headers;
use crate::shape::{self, Input, Location};

/// Most `Set-Cookie` fields of a response read.
pub const MAX_SET_COOKIES: usize = 64;
/// Most bytes of a response body read for a bearer token.
pub const MAX_RESPONSE_BODY: usize = 1024 * 1024;
/// Deepest JSON nesting searched for a bearer token.
pub const MAX_JSON_DEPTH: usize = 16;
/// Most JSON values visited searching for a bearer token.
pub const MAX_JSON_NODES: usize = 4096;

/// The response to a request, as recognition reads it.
#[derive(Debug, Clone, Copy)]
pub struct Answer<'a> {
    /// The status code, when the status line parsed.
    pub status: Option<u16>,
    /// The headers.
    pub headers: &'a Headers,
    /// The body, content-decoded by the caller.
    pub body: &'a [u8],
}

/// What a field is, by its name (module doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// A password, passphrase or PIN the person typed.
    Password,
    /// The user name or e-mail address.
    User,
    /// A CSRF token or nonce the server hands out.
    AntiForgery,
    /// Another credential-like value (a one-time code, a client secret).
    Credential,
    /// Anything else.
    Other,
}

impl Role {
    /// The name in JSON and text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::User => "user",
            Self::AntiForgery => "anti-forgery",
            Self::Credential => "credential",
            Self::Other => "other",
        }
    }
}

/// Why a request is a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signal {
    /// A password-like field.
    PasswordField,
    /// A user field and a password field.
    UserAndPassword,
    /// The response sets a new session-like cookie.
    SessionCookie,
    /// The response returns a bearer token.
    BearerToken,
}

impl Signal {
    /// The name in JSON and text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordField => "password-field",
            Self::UserAndPassword => "user-and-password",
            Self::SessionCookie => "session-cookie",
            Self::BearerToken => "bearer-token",
        }
    }
}

/// Something worth saying about a recognised login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flag {
    /// A password or credential is in the URL's query (a `GET` login, or a
    /// form that sends it there): it is in logs and history.
    CredentialInUrl,
    /// One password field name occurs more than once; the first value is
    /// the one kept.
    DuplicatePassword,
    /// A bound cut the parameters (the request is larger than recognition
    /// reads).
    Truncated,
    /// The response is a 4xx or 5xx: the login probably failed.
    Refused,
    /// No response was recorded.
    NoResponse,
}

impl Flag {
    /// The name in JSON and text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CredentialInUrl => "credential-in-url",
            Self::DuplicatePassword => "duplicate-password",
            Self::Truncated => "truncated",
            Self::Refused => "refused",
            Self::NoResponse => "no-response",
        }
    }
}

/// One field of a login request. No value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Where it is.
    pub location: Location,
    /// Its name as `crate::shape` gives it (for JSON, the path from the root).
    pub name: String,
    /// The name its role was decided on: the last key of a JSON path,
    /// otherwise the name.
    pub leaf: String,
    /// Which occurrence of this location and name, from 0.
    pub occurrence: usize,
    /// What it is.
    pub role: Role,
}

/// A recognised login. Names only, no values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// Why it is one, strongest first.
    pub signals: Vec<Signal>,
    /// The query, form, JSON and multipart fields of the request, in order.
    pub fields: Vec<Field>,
    /// Names of the session-like cookies the response sets.
    pub session_cookies: Vec<String>,
    /// The RFC 6901 pointer of the bearer token in the response body.
    pub bearer: Option<String>,
    /// What is worth saying about it.
    pub flags: Vec<Flag>,
}

impl Login {
    /// The fields with `role`.
    pub fn with_role(&self, role: Role) -> impl Iterator<Item = &Field> {
        self.fields.iter().filter(move |f| f.role == role)
    }

    /// True when it has `flag`.
    #[must_use]
    pub fn has(&self, flag: Flag) -> bool {
        self.flags.contains(&flag)
    }
}

/// The role of a field named `leaf` (module doc, the table).
#[must_use]
pub fn role_of(leaf: &str) -> Role {
    let n = normalize(leaf);
    if n.is_empty() {
        return Role::Other;
    }
    let password = (n.contains("pass") && !n.contains("passport"))
        || n.contains("pwd")
        || n == "pin"
        || n == "passcode";
    if password {
        return Role::Password;
    }
    if ["csrf", "xsrf", "nonce", "authenticity"]
        .iter()
        .any(|p| n.contains(p))
    {
        return Role::AntiForgery;
    }
    if n.contains("user")
        || n.contains("login")
        || n.contains("email")
        || matches!(n.as_str(), "uid" | "mail" | "account" | "acct")
    {
        // `user_token` is a credential, not a user name.
        if !is_credential_name(leaf) {
            return Role::User;
        }
    }
    if is_credential_name(leaf) {
        return Role::Credential;
    }
    Role::Other
}

/// The last key of a JSON path as `crate::shape` writes it (`$.a.b`,
/// `$.items[0].qty`, `$["odd key"]`): the last segment that is not an
/// index. Other names are returned as they are.
#[must_use]
pub fn leaf_name(location: Location, name: &str) -> String {
    if location != Location::Json {
        return name.to_owned();
    }
    name.split(['.', '[', ']'])
        .map(|s| s.trim_matches('"'))
        .rfind(|s| !s.is_empty() && *s != "$" && !s.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or(name)
        .to_owned()
}

/// Recognises a login from a request and its response (module doc).
/// `None` when it is not one. Never panics; bounded.
#[must_use]
pub fn recognise(request: &Input<'_>, response: Option<&Answer<'_>>) -> Option<Login> {
    let analysis = shape::analyze(request);
    let fields: Vec<Field> = analysis
        .params
        .iter()
        .filter(|p| {
            matches!(
                p.location,
                Location::Query | Location::Form | Location::Json | Location::Multipart
            )
        })
        .map(|p| {
            let leaf = leaf_name(p.location, &p.name);
            Field {
                location: p.location,
                role: role_of(&leaf),
                name: p.name.clone(),
                leaf,
                occurrence: p.occurrence,
            }
        })
        .collect();

    let mut password_names: Vec<String> = Vec::new();
    for f in fields.iter().filter(|f| f.role == Role::Password) {
        let n = normalize(&f.leaf);
        if !password_names.contains(&n) {
            password_names.push(n);
        }
    }
    if password_names.len() > 1 {
        return None;
    }
    let cookies = response.map_or_else(Vec::new, |r| session_cookies(request, r));
    let bearer = response.and_then(bearer_pointer);
    let mut signals = Vec::new();
    if password_names.len() == 1 {
        signals.push(Signal::PasswordField);
        if fields.iter().any(|f| f.role == Role::User) {
            signals.push(Signal::UserAndPassword);
        }
    } else if !fields.iter().any(|f| f.role == Role::Credential)
        || (cookies.is_empty() && bearer.is_none())
    {
        return None;
    }
    if !cookies.is_empty() {
        signals.push(Signal::SessionCookie);
    }
    if bearer.is_some() {
        signals.push(Signal::BearerToken);
    }

    let mut flags = Vec::new();
    if fields.iter().any(|f| {
        f.location == Location::Query && matches!(f.role, Role::Password | Role::Credential)
    }) {
        flags.push(Flag::CredentialInUrl);
    }
    if fields
        .iter()
        .any(|f| f.role == Role::Password && f.occurrence > 0)
    {
        flags.push(Flag::DuplicatePassword);
    }
    if analysis.truncated {
        flags.push(Flag::Truncated);
    }
    match response {
        None => flags.push(Flag::NoResponse),
        Some(r) if r.status.is_some_and(|s| s >= 400) => flags.push(Flag::Refused),
        Some(_) => {}
    }
    Some(Login {
        signals,
        fields,
        session_cookies: cookies,
        bearer,
        flags,
    })
}

/// Longest bearer token [`bearer_token`] accepts, in bytes.
pub const MAX_BEARER_TOKEN: usize = 8192;

/// Shortest bearer token [`bearer_token`] accepts, in bytes.
pub const MIN_BEARER_TOKEN: usize = 8;

/// Hex digits in a token [`fingerprint`].
pub const FINGERPRINT_LEN: usize = 8;

/// bn-oy72: the token of a request's first `Authorization: Bearer` header.
///
/// The scheme is compared without case. The token is at least
/// [`MIN_BEARER_TOKEN`] and at most [`MAX_BEARER_TOKEN`] bytes of visible
/// ASCII with no space, and not a placeholder a page sends before it has
/// a token (`null`, `undefined`). `None` otherwise. The token is a
/// credential: show it only as its [`fingerprint`].
#[must_use]
pub fn bearer_token(headers: &Headers) -> Option<&[u8]> {
    bearer_value(headers.get(b"authorization")?)
}

/// What follows the scheme of one value `Bearer <rest>`, trimmed.
///
/// The scheme is compared without case (HTTP schemes have none), then at
/// least one space. No rule on the rest's size or bytes: a caller
/// that needs one applies its own ([`bearer_value`]). `None` for another
/// scheme or no rest.
#[must_use]
pub fn bearer_rest(value: &[u8]) -> Option<&[u8]> {
    let value = value.trim_ascii();
    let (scheme, rest) = value.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"bearer") || rest.first().is_none_or(|b| *b != b' ') {
        return None;
    }
    Some(rest.trim_ascii())
}

/// The token of one `Authorization` value `Bearer <token>`, as
/// [`bearer_token`] reads it: [`bearer_rest`], then the token's shape.
#[must_use]
pub fn bearer_value(value: &[u8]) -> Option<&[u8]> {
    let token = bearer_rest(value)?;
    let placeholder = [&b"undefined"[..], b"null", b"nullnull", b"[object Object]"]
        .iter()
        .any(|p| token.eq_ignore_ascii_case(p));
    let shaped = (MIN_BEARER_TOKEN..=MAX_BEARER_TOKEN).contains(&token.len())
        && token.iter().all(u8::is_ascii_graphic);
    (shaped && !placeholder).then_some(token)
}

/// bn-oy72: a short, stable name for a credential value that does not
/// reveal it: the first [`FINGERPRINT_LEN`] hex digits of its SHA-256.
#[must_use]
pub fn fingerprint(value: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(value);
    let mut out = String::with_capacity(FINGERPRINT_LEN);
    for byte in digest.iter().take(FINGERPRINT_LEN / 2) {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A cookie name that looks like a session's.
#[must_use]
pub fn is_session_cookie_name(name: &str) -> bool {
    let n = normalize(name);
    ["sess", "sid", "auth", "token", "jwt", "remember"]
        .iter()
        .any(|p| n.contains(p))
}

/// The names of the new session-like cookies `response` sets.
fn session_cookies(request: &Input<'_>, response: &Answer<'_>) -> Vec<String> {
    let sent = |name: &str, value: &str| {
        request.headers.is_some_and(|h| {
            h.get_all(b"cookie").any(|line| {
                line.split(|&b| b == b';').any(|pair| {
                    let pair = pair.trim_ascii();
                    pair.split(|&b| b == b'=').next() == Some(name.as_bytes())
                        && pair.get(name.len() + 1..) == Some(value.as_bytes())
                })
            })
        })
    };
    let mut out: Vec<String> = Vec::new();
    for line in response
        .headers
        .get_all(b"set-cookie")
        .take(MAX_SET_COOKIES)
    {
        let Ok(cookie) = parse_set_cookie(line) else {
            continue;
        };
        let value = cookie.value.expose_secret();
        if cookie.name.is_empty()
            || value.is_empty()
            || cookie.max_age.is_some_and(|age| age <= 0)
            || !is_session_cookie_name(&cookie.name)
            || sent(&cookie.name, value)
            || out.contains(&cookie.name)
        {
            continue;
        }
        out.push(cookie.name);
    }
    out
}

/// Names a bearer token is returned under (normalised).
const TOKEN_KEYS: &[&str] = &[
    "accesstoken",
    "token",
    "idtoken",
    "authtoken",
    "bearertoken",
    "jwt",
];

/// The pointer of the first bearer-token leaf of a JSON response.
fn bearer_pointer(response: &Answer<'_>) -> Option<String> {
    let body = response.body;
    if body.is_empty() || body.len() > MAX_RESPONSE_BODY {
        return None;
    }
    let declared_json = response
        .headers
        .get(b"content-type")
        .is_some_and(|ct| ct.windows(4).any(|w| w.eq_ignore_ascii_case(b"json")));
    let starts_object = body
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{');
    if !declared_json && !starts_object {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let mut budget = MAX_JSON_NODES;
    find_token(&value, "", 0, &mut budget)
}

fn find_token(
    value: &serde_json::Value,
    pointer: &str,
    depth: usize,
    budget: &mut usize,
) -> Option<String> {
    if *budget == 0 || depth > MAX_JSON_DEPTH {
        return None;
    }
    *budget -= 1;
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let here = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                if let serde_json::Value::String(s) = child
                    && !s.is_empty()
                    && TOKEN_KEYS.contains(&normalize(key).as_str())
                {
                    return Some(here);
                }
                if let Some(found) = find_token(child, &here, depth + 1, budget) {
                    return Some(found);
                }
                if *budget == 0 {
                    return None;
                }
            }
            None
        }
        serde_json::Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                if let Some(found) = find_token(child, &format!("{pointer}/{i}"), depth + 1, budget)
                {
                    return Some(found);
                }
                if *budget == 0 {
                    return None;
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
