//! JWT fixtures for release 1.1: a weak-secret endpoint and the classic
//! verification mistakes, each beside a correct twin (bn-cr34).
//!
//! Owner: bn-cr34 (notes/m6-5-layout.md). Readers: `token decode` (bn-1645),
//! `token edit --sign` (bn-2znx), `token crack` (bn-1r3d), `token attack`
//! (bn-1hvi), `token --apply` (bn-2r2w).
//!
//! **Every secret here is a public test constant.** They are named
//! [`PUBLIC_TEST_WEAK_SECRET`] and [`PUBLIC_TEST_STRONG_SECRET`], protect
//! nothing and are in the source on purpose. The testbed binds only to
//! loopback.
//!
//! # Rows
//!
//! A row is one verifier, `{name}` in `/app/jwt/{name}/...`. Each planted
//! row has a twin that is the same code with the mistake left out, so a test
//! (or `token attack`) sends the same token to both and only the planted row
//! accepts it:
//!
//! | Row | Secret | What it does |
//! |---|---|---|
//! | weak | [`PUBLIC_TEST_WEAK_SECRET`] | PLANTED: HS256 with a secret that is in [`WORDLIST`], otherwise correct |
//! | weak-control | [`PUBLIC_TEST_STRONG_SECRET`] | Control: the same, with a secret that is not in any list |
//! | alg-none | strong | PLANTED: accepts `alg: none` in any case, with any signature part; HS256 is checked |
//! | alg-none-control | strong | Control: only HS256 (`alg: none` is refused) |
//! | no-sig | strong | PLANTED: needs `alg: HS256` and never compares the signature |
//! | no-sig-control | strong | Control: the signature is compared |
//! | no-exp | strong | PLANTED: checks the signature and ignores `exp` and `nbf` |
//! | no-exp-control | strong | Control: `exp` and `nbf` are checked |
//!
//! A correct row refuses a token that is not `header.payload.signature` of
//! base64url text, a header that is not a JSON object with `alg`, any `alg`
//! but `HS256`, a signature that is not the HMAC-SHA-256 of
//! `header.payload` under its secret, a payload that is not a JSON object, an
//! `exp` that is not later than now and an `nbf` that is later than now. A
//! missing `exp` or `nbf` is accepted. There is no leeway.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/jwt/rows` | The rows and what each one is, as JSON (no secret) |
//! | `POST /app/jwt/{name}/login` | Form `username` and `password` of a testbed user: `{"token": ...}`, a token of the row's secret (`sub`, `role`, `iat`, `nbf`, `exp` an hour after `iat`); a wrong login `401`; an unknown row `404` |
//! | `GET /app/jwt/{name}/whoami` | `Authorization: Bearer <token>`: `200` `{"row", "sub", "role"}` when the row accepts it, else `401` with `WWW-Authenticate` and a `reason` |
//! | `GET /app/jwt/{name}/admin` | As `whoami`, and `200` `{"admin": true}` only when the accepted token's `role` is `admin`, else `403` |
//! | `GET /app/_jwt/clock` | Test-only: the clock a row judges `exp` and `nbf` by |
//! | `POST /app/_jwt/clock` | Test-only: `?now=SECONDS` sets it, `?clear=1` goes back to [`FIXED_NOW`] |
//!
//! # The clock
//!
//! `exp`, `nbf` and the `iat` of a new token come from one clock, in this
//! order: the request's `X-Testbed-Now` header (seconds since the epoch, as
//! the challenge fixtures read it), else the value `POST /app/_jwt/clock` set
//! (a replayed request cannot add a header, so a lab test sets the lab clock's
//! time here before each step), else [`FIXED_NOW`]. The wall clock is never
//! read, so a token is the same bytes for the same login at the same time, and
//! a lab test moves time by setting the clock. `POST /app/_reset` clears it.
//!
//! # Counters
//!
//! [`COUNTERS`]: per row, `jwt_<row>_accepted` and `jwt_<row>_rejected` (each
//! `whoami` or `admin` request counts one, by whether the row accepted the
//! token) and `jwt_<row>_admin` (an `admin` request that was granted), with
//! `_` for `-` in the row name; and `jwt_login` and `jwt_login_failed`. All go
//! back to 0 on `POST /app/_reset`.

use std::io;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::auth::{Form, Out};
use super::challenge::FIXED_NOW;
use super::router::{AppRoute, Call};
use super::state::{self, State};
use crate::server::{Conn, Next, Request, Stream};

/// The word list the weak row's secret is in (`fixtures/jwt/wordlist.txt`),
/// one candidate per line: what `token crack` is given in tests.
pub const WORDLIST: &str = include_str!("../../../fixtures/jwt/wordlist.txt");

/// A public test constant. The `weak` row signs with it, and it is a line of
/// [`WORDLIST`].
pub const PUBLIC_TEST_WEAK_SECRET: &str = "changeme";

/// A public test constant. Every other row signs with it. It is not in
/// [`WORDLIST`]; it is only "strong" in that a list does not hold it.
pub const PUBLIC_TEST_STRONG_SECRET: &str = "testbed-public-test-secret-not-a-real-key-7f3a9c1e";

/// How long a new token lives, in seconds.
pub const LIFETIME: u64 = 3600;

/// The largest token read, in bytes.
const MAX_TOKEN: usize = 4096;
/// The largest clock value taken (2100-01-01).
const MAX_NOW: u64 = 4_102_444_800;

/// One verifier.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    /// The `{name}` in the route.
    pub name: &'static str,
    /// What it signs and verifies with.
    pub secret: &'static str,
    /// Accepts `alg: none` (any case) without a signature.
    pub alg_none: bool,
    /// Compares the signature of an `HS256` token.
    pub check_sig: bool,
    /// Checks `exp` and `nbf`.
    pub check_time: bool,
    /// `Some(what)` for a planted mistake, `None` for a control.
    pub planted: Option<&'static str>,
    /// Counter: tokens accepted.
    pub accepted: &'static str,
    /// Counter: tokens refused.
    pub rejected: &'static str,
    /// Counter: admin requests granted.
    pub admin: &'static str,
}

macro_rules! row {
    ($name:literal, $id:literal, $secret:expr, $alg_none:expr, $sig:expr, $time:expr, $planted:expr) => {
        Row {
            name: $name,
            secret: $secret,
            alg_none: $alg_none,
            check_sig: $sig,
            check_time: $time,
            planted: $planted,
            accepted: concat!("jwt_", $id, "_accepted"),
            rejected: concat!("jwt_", $id, "_rejected"),
            admin: concat!("jwt_", $id, "_admin"),
        }
    };
}

/// Every row, planted ones each followed by their control.
pub const ROWS: &[Row] = &[
    row!(
        "weak",
        "weak",
        PUBLIC_TEST_WEAK_SECRET,
        false,
        true,
        true,
        Some("weak secret")
    ),
    row!(
        "weak-control",
        "weak_control",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        true,
        true,
        None
    ),
    row!(
        "alg-none",
        "alg_none",
        PUBLIC_TEST_STRONG_SECRET,
        true,
        true,
        true,
        Some("alg none accepted")
    ),
    row!(
        "alg-none-control",
        "alg_none_control",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        true,
        true,
        None
    ),
    row!(
        "no-sig",
        "no_sig",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        false,
        true,
        Some("signature not checked")
    ),
    row!(
        "no-sig-control",
        "no_sig_control",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        true,
        true,
        None
    ),
    row!(
        "no-exp",
        "no_exp",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        true,
        false,
        Some("exp and nbf ignored")
    ),
    row!(
        "no-exp-control",
        "no_exp_control",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        true,
        true,
        None
    ),
];

/// The row called `name`.
#[must_use]
pub fn row(name: &str) -> Option<&'static Row> {
    ROWS.iter().find(|r| r.name == name)
}

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new("GET", "/app/jwt/rows", "rows", "the verifier rows, as JSON"),
    AppRoute::new(
        "POST",
        "/app/jwt/{name}/login",
        "login",
        "a token of the row's secret for a testbed user",
    ),
    AppRoute::new(
        "GET",
        "/app/jwt/{name}/whoami",
        "whoami",
        "who the bearer token names, if the row accepts it",
    ),
    AppRoute::new(
        "GET",
        "/app/jwt/{name}/admin",
        "admin",
        "200 only for an accepted token whose role is admin",
    ),
    AppRoute::new(
        "GET",
        "/app/_jwt/clock",
        "clock",
        "the clock the rows judge exp and nbf by",
    ),
    AppRoute::new(
        "POST",
        "/app/_jwt/clock",
        "clock_set",
        "set the clock (now=SECONDS) or clear it (clear=1)",
    ),
];

/// The counter names of this module; each is listed in `state::KNOWN_COUNTERS`.
pub const COUNTERS: &[&str] = &[
    "jwt_login",
    "jwt_login_failed",
    "jwt_weak_accepted",
    "jwt_weak_rejected",
    "jwt_weak_admin",
    "jwt_weak_control_accepted",
    "jwt_weak_control_rejected",
    "jwt_weak_control_admin",
    "jwt_alg_none_accepted",
    "jwt_alg_none_rejected",
    "jwt_alg_none_admin",
    "jwt_alg_none_control_accepted",
    "jwt_alg_none_control_rejected",
    "jwt_alg_none_control_admin",
    "jwt_no_sig_accepted",
    "jwt_no_sig_rejected",
    "jwt_no_sig_admin",
    "jwt_no_sig_control_accepted",
    "jwt_no_sig_control_rejected",
    "jwt_no_sig_control_admin",
    "jwt_no_exp_accepted",
    "jwt_no_exp_rejected",
    "jwt_no_exp_admin",
    "jwt_no_exp_control_accepted",
    "jwt_no_exp_control_rejected",
    "jwt_no_exp_control_admin",
];

/// The clock setting kept in the state (`POST /app/_reset` clears it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JwtState {
    now: Option<u64>,
}

/// The time the rows judge `req` by (module docs, "The clock").
#[must_use]
pub fn now(req: &Request) -> u64 {
    req.header("x-testbed-now")
        .filter(|v| v.len() <= 10)
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v <= MAX_NOW)
        .or_else(|| state::with(|s| s.jwt.now))
        .unwrap_or(FIXED_NOW)
}

// ---------------------------------------------------------------------------
// base64url and HMAC-SHA-256, small and checked against known vectors
// ---------------------------------------------------------------------------

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding.
#[must_use]
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (chunk.get(1).map_or(0, |b| u32::from(*b)) << 8)
            | chunk.get(2).map_or(0, |b| u32::from(*b));
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * i)) & 63;
            out.push(char::from(ALPHABET[index as usize]));
        }
    }
    out
}

/// Bytes of base64url text without padding; `None` for any other character
/// or a length no encoding gives.
#[must_use]
pub fn unb64url(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in text.bytes() {
        let v = ALPHABET.iter().position(|c| *c == b)?;
        acc = (acc << 6) | u32::try_from(v).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// HMAC-SHA-256 (RFC 2104).
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

// ---------------------------------------------------------------------------
// Issuing and verifying
// ---------------------------------------------------------------------------

/// `{"alg":"HS256","typ":"JWT"}`, base64url.
const HEADER_HS256: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

/// A token for `sub` with `role`, signed with `secret`, issued at `now`.
#[must_use]
pub fn issue(secret: &str, sub: &str, role: &str, now: u64) -> String {
    let payload = format!(
        "{{\"sub\":\"{sub}\",\"role\":\"{role}\",\"iat\":{now},\"nbf\":{now},\"exp\":{}}}",
        now + LIFETIME
    );
    let signing = format!("{HEADER_HS256}.{}", b64url(payload.as_bytes()));
    let sig = hmac_sha256(secret.as_bytes(), signing.as_bytes());
    format!("{signing}.{}", b64url(&sig))
}

/// Why a row refused a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No `Authorization: Bearer` header.
    Missing,
    /// Not three parts of base64url text, a header or payload that is not a
    /// JSON object, or too long.
    Malformed,
    /// An `alg` the row does not take.
    Alg,
    /// The signature is not the HMAC of the row's secret.
    Signature,
    /// `exp` is not later than now.
    Expired,
    /// `nbf` is later than now.
    NotYetValid,
}

impl Refusal {
    /// The `reason` the answer states.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::Alg => "alg",
            Self::Signature => "signature",
            Self::Expired => "expired",
            Self::NotYetValid => "not-yet-valid",
        }
    }
}

/// What a row accepted: the claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The `sub` claim (empty when absent).
    pub sub: String,
    /// The `role` claim (empty when absent).
    pub role: String,
}

fn json_part(text: &str) -> Option<Value> {
    let value: Value = serde_json::from_slice(&unb64url(text)?).ok()?;
    value.is_object().then_some(value)
}

/// A time claim (RFC 7519 4.1.4 `NumericDate`).
#[derive(Clone, Copy, Debug)]
enum Date {
    /// A whole number of seconds, exact.
    Whole(u64),
    /// A number written with a fraction or an exponent. JSON parsing has
    /// already rounded it to the nearest `f64`, so its true value may be a
    /// little above or below this one.
    Inexact(f64),
}

impl Date {
    /// Past `exp` at `now`. Safe for an inexact value too: `now` is whole,
    /// and rounding never moves a value across a whole second below 2^53.
    fn expired(self, now: u64) -> bool {
        match self {
            Self::Whole(exp) => now >= exp,
            Self::Inexact(exp) => seconds(now) >= exp,
        }
    }

    /// Before `nbf` at `now`. An inexact value is refused until `now` is
    /// strictly past it: its true value may be above the rounded one
    /// (`2000000000.0000001` parses as `2000000000.0`), so a token is never
    /// taken early. At worst it is taken up to a second late.
    fn not_yet(self, now: u64) -> bool {
        match self {
            Self::Whole(nbf) => now < nbf,
            Self::Inexact(nbf) => seconds(now) <= nbf,
        }
    }
}

/// Time claim `name`: `None` only when it is absent. A present claim that is
/// not a non-negative JSON number, or an inexact one at or past 2^53 s
/// (where whole seconds are no longer exact), refuses the token, so a row
/// that checks time can never take a bad claim as a missing one.
fn numeric_date(claims: &Value, name: &str) -> Result<Option<Date>, Refusal> {
    /// 2^53: below it every whole number of seconds is an exact `f64`.
    const EXACT: f64 = 9_007_199_254_740_992.0;
    let Some(value) = claims.get(name) else {
        return Ok(None);
    };
    if let Some(secs) = value.as_u64() {
        return Ok(Some(Date::Whole(secs)));
    }
    match value.as_f64() {
        // NaN and the infinities are outside the range.
        Some(secs) if (0.0..EXACT).contains(&secs) => Ok(Some(Date::Inexact(secs))),
        _ => Err(Refusal::Malformed),
    }
}

/// `now` as an `f64` to compare with an inexact time claim. Exact for every
/// time below 2^53 seconds (285 million years), which covers every clock.
#[allow(clippy::cast_precision_loss)]
const fn seconds(now: u64) -> f64 {
    now as f64
}

/// Judge `token` by `row` at time `now`.
///
/// # Errors
/// The [`Refusal`] when the row does not accept it.
pub fn verify(row: &Row, token: &str, now: u64) -> Result<Accepted, Refusal> {
    if token.len() > MAX_TOKEN {
        return Err(Refusal::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(head), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    let header = json_part(head).ok_or(Refusal::Malformed)?;
    let claims = json_part(payload).ok_or(Refusal::Malformed)?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    if row.alg_none && alg.eq_ignore_ascii_case("none") {
        // The mistake: no signature is needed.
    } else if alg != "HS256" {
        return Err(Refusal::Alg);
    } else if row.check_sig {
        let want = b64url(&hmac_sha256(
            row.secret.as_bytes(),
            format!("{head}.{payload}").as_bytes(),
        ));
        if !constant_time_eq(want.as_bytes(), sig.as_bytes()) {
            return Err(Refusal::Signature);
        }
    }
    if row.check_time {
        if let Some(exp) = numeric_date(&claims, "exp")?
            && exp.expired(now)
        {
            return Err(Refusal::Expired);
        }
        if let Some(nbf) = numeric_date(&claims, "nbf")?
            && nbf.not_yet(now)
        {
            return Err(Refusal::NotYetValid);
        }
    }
    let text = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    Ok(Accepted {
        sub: text("sub"),
        role: text("role"),
    })
}

/// The token of an `Authorization: Bearer` header.
fn bearer(req: &Request) -> Option<String> {
    let value = String::from_utf8_lossy(req.header("authorization")?).into_owned();
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim().to_owned())
}

fn unauthorized(refusal: Refusal) -> Out {
    Out::json(
        401,
        &json!({ "error": "invalid token", "reason": refusal.as_str() }),
    )
    .with_header(
        "WWW-Authenticate",
        "Bearer error=\"invalid_token\"".to_owned(),
    )
}

fn rows_json() -> Out {
    let rows: Vec<Value> = ROWS
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "planted": r.planted,
                "control": r.planted.is_none(),
                "login": format!("/app/jwt/{}/login", r.name),
                "whoami": format!("/app/jwt/{}/whoami", r.name),
                "admin": format!("/app/jwt/{}/admin", r.name),
            })
        })
        .collect();
    Out::json(200, &json!({ "rows": rows }))
}

fn login(row: &Row, req: &Request, body: &[u8]) -> Out {
    let form = Form::parse(body);
    let Some(user) = State::check_login(
        form.get("username").unwrap_or(""),
        form.get("password").unwrap_or(""),
    ) else {
        state::bump("jwt_login_failed");
        return Out::json(401, &json!({ "error": "bad login" }));
    };
    state::bump("jwt_login");
    let token = issue(row.secret, user.name, user.role, now(req));
    Out::json(200, &json!({ "token": token }))
}

fn check(row: &Row, req: &Request) -> Result<Accepted, Out> {
    let result = bearer(req)
        .ok_or(Refusal::Missing)
        .and_then(|token| verify(row, &token, now(req)));
    match result {
        Ok(accepted) => {
            state::bump(row.accepted);
            Ok(accepted)
        }
        Err(refusal) => {
            state::bump(row.rejected);
            Err(unauthorized(refusal))
        }
    }
}

fn clock(req: &Request, set: bool) -> Out {
    if set {
        if req.param("clear") == Some("1") {
            state::with(|s| s.jwt.now = None);
        } else {
            match req
                .param("now")
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| *v <= MAX_NOW)
            {
                Some(now) => state::with(|s| s.jwt.now = Some(now)),
                None => return Out::json(400, &json!({ "error": "now must be seconds" })),
            }
        }
    }
    let set_to = state::with(|s| s.jwt.now);
    Out::json(
        200,
        &json!({ "now": set_to.unwrap_or(FIXED_NOW), "set": set_to.is_some(), "default": FIXED_NOW }),
    )
}

/// The answer to `call`; `body` is the request body (read for a `POST`).
#[must_use]
pub fn handle(call: &Call, req: &Request, body: &[u8]) -> Out {
    match call.id {
        "rows" => return rows_json(),
        "clock" => return clock(req, false),
        "clock_set" => return clock(req, true),
        _ => {}
    }
    let Some(row) = call.params.get("name").and_then(row) else {
        return Out::json(404, &json!({ "error": "no such row" }));
    };
    match call.id {
        "login" => login(row, req, body),
        "whoami" => match check(row, req) {
            Ok(a) => Out::json(
                200,
                &json!({ "row": row.name, "sub": a.sub, "role": a.role }),
            ),
            Err(out) => out,
        },
        "admin" => match check(row, req) {
            Ok(a) if a.role == "admin" => {
                state::bump(row.admin);
                Out::json(
                    200,
                    &json!({ "row": row.name, "admin": true, "sub": a.sub }),
                )
            }
            Ok(_) => Out::json(403, &json!({ "error": "forbidden" })),
            Err(out) => out,
        },
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let body = conn.read_body(req, true).await?;
    let out = handle(call, req, &body);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::super::state::KNOWN_COUNTERS;
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn doc_table_matches_routes_and_counters() {
        let documented = documented_rows(include_str!("jwt.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        for name in COUNTERS {
            assert!(KNOWN_COUNTERS.contains(name), "{name}");
        }
        let mut from_rows: Vec<&str> = ROWS
            .iter()
            .flat_map(|r| [r.accepted, r.rejected, r.admin])
            .collect();
        from_rows.extend(["jwt_login", "jwt_login_failed"]);
        from_rows.sort_unstable();
        let mut listed = COUNTERS.to_vec();
        listed.sort_unstable();
        assert_eq!(from_rows, listed);
    }

    /// A token for `claims` (a JSON object's text) signed with `secret`.
    fn signed(secret: &str, claims: &str) -> String {
        let signing = format!("{HEADER_HS256}.{}", b64url(claims.as_bytes()));
        let sig = hmac_sha256(secret.as_bytes(), signing.as_bytes());
        format!("{signing}.{}", b64url(&sig))
    }

    #[test]
    fn a_present_time_claim_that_is_not_a_numeric_date_is_refused() {
        // Review cr-1ldlsb th-13r5bk: `exp:"0"` and a string `nbf` were
        // read as absent, so a control took them.
        let now = 2_000_000_000_u64;
        for row in ROWS.iter().filter(|r| r.check_time) {
            for bad in [
                r#""0""#,
                &format!("\"{}\"", now + 3600),
                "-1",
                "null",
                "true",
                "[1]",
                "{}",
                "1e400",
            ] {
                for claim in ["exp", "nbf"] {
                    let token = signed(
                        row.secret,
                        &format!(r#"{{"sub":"a","role":"admin","{claim}":{bad}}}"#),
                    );
                    assert_eq!(
                        verify(row, &token, now),
                        Err(Refusal::Malformed),
                        "{} {claim}={bad}",
                        row.name
                    );
                }
            }
            // Absent claims, a whole and a fractional NumericDate still pass.
            for good in [
                r#"{"sub":"a","role":"admin"}"#.to_owned(),
                format!(r#"{{"sub":"a","role":"admin","exp":{}}}"#, now + 60),
                format!(
                    r#"{{"sub":"a","role":"admin","exp":{}.5,"nbf":{}.5}}"#,
                    now + 60,
                    now - 60
                ),
            ] {
                let token = signed(row.secret, &good);
                assert!(verify(row, &token, now).is_ok(), "{} {good}", row.name);
            }
            // The fraction counts both ways (review cr-1ldlsb round 2: `nbf`
            // 2000000000.9 was cut to `now` and so taken early).
            let before = now - 1;
            for (claims, want) in [
                // Round 3: parses as exactly `now`, but its true value is
                // later, so an inexact `nbf` must be strictly past.
                (format!(r#""nbf":{now}.0000001"#), Err(Refusal::NotYetValid)),
                (format!(r#""nbf":{now}.0"#), Err(Refusal::NotYetValid)),
                (format!(r#""nbf":{before}.0000001"#), Ok(())),
                (format!(r#""exp":{now}.0000001"#), Err(Refusal::Expired)),
                (r#""nbf":1e16"#.to_owned(), Err(Refusal::Malformed)),
                (
                    r#""exp":9007199254740992.5"#.to_owned(),
                    Err(Refusal::Malformed),
                ),
                (format!(r#""nbf":{now}.9"#), Err(Refusal::NotYetValid)),
                (format!(r#""nbf":{before}.9"#), Ok(())),
                (format!(r#""exp":{now}.9"#), Ok(())),
                (format!(r#""exp":{before}.9"#), Err(Refusal::Expired)),
                (format!(r#""exp":{now}"#), Err(Refusal::Expired)),
                (format!(r#""nbf":{now}"#), Ok(())),
            ] {
                let token = signed(
                    row.secret,
                    &format!(r#"{{"sub":"a","role":"admin",{claims}}}"#),
                );
                assert_eq!(
                    verify(row, &token, now).map(|_| ()),
                    want,
                    "{} {claims}",
                    row.name
                );
            }
        }
    }

    #[test]
    fn base64url_matches_known_vectors() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
            ("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", HEADER_HS256),
            ("??>>", "Pz8-Pg"),
        ] {
            assert_eq!(b64url(plain.as_bytes()), coded, "{plain}");
            assert_eq!(
                unb64url(coded).as_deref(),
                Some(plain.as_bytes()),
                "{coded}"
            );
        }
        for bad in ["Z", "Zg==", "Zm9v+", "Zm 9v", "Zm9v/"] {
            assert_eq!(unb64url(bad), None, "{bad}");
        }
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        // Test cases 1, 2 and 6 (a key longer than the block).
        let hex = |d: [u8; 32]| {
            d.iter().fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            })
        };
        assert_eq!(
            hex(hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn the_weak_secret_is_in_the_list_and_the_strong_one_is_not() {
        let words: Vec<&str> = WORDLIST.lines().collect();
        assert!(words.contains(&PUBLIC_TEST_WEAK_SECRET));
        assert!(!words.contains(&PUBLIC_TEST_STRONG_SECRET));
        assert!(words.len() < 100, "a small list");
        assert!(words.iter().all(|w| !w.is_empty() && w.trim() == *w));
    }

    #[test]
    fn rows_are_each_planted_or_a_control_of_the_one_before() {
        for pair in ROWS.chunks(2) {
            assert!(pair[0].planted.is_some(), "{}", pair[0].name);
            assert!(pair[1].planted.is_none(), "{}", pair[1].name);
            assert_eq!(pair[1].name, format!("{}-control", pair[0].name));
        }
        assert!(row("no-sig").is_some() && row("nope").is_none());
    }
}
