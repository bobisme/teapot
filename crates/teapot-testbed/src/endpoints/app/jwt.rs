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
//! | kid | strong | PLANTED (bn-1hvi): the key is the file `kid` names under a key directory; a `kid` that climbs to `/dev/null`, or an empty `kid`, reads an empty key |
//! | kid-control | strong | Control: `kid` is ignored; the secret is fixed |
//!
//! bn-1hvi adds the RS256 rows ([`RS_ROWS`]): each signs and verifies with
//! [`SERVER_KEY`] (RS256, `kid` `server-1`) and checks `exp` and `nbf`.
//! [`OPERATOR_KEY`] is the operator's own key in a lab test: a public test
//! P-256 key.
//!
//! | Row | What it does |
//! |---|---|
//! | rs-confusion | PLANTED: also takes `HS256`, its HMAC secret the text of [`SERVER_PUBLIC_PEM`] |
//! | rs-jwk | PLANTED: verifies with the key the token's `jwk` header holds |
//! | rs-jku | PLANTED: a `jku` whose path is `/app/_jwt/operator-jwks`, on any host, gives [`OPERATOR_KEY`] (as if fetched; nothing is fetched) |
//! | rs-x5u | PLANTED: an `x5u` whose path is `/app/_jwt/operator-x5u`, on any host, gives [`OPERATOR_KEY`] (as if fetched) |
//! | rs-control | Control: only `RS256` with [`SERVER_KEY`]; `jwk`, `jku` and `x5u` are ignored |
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
//! | `GET /app/jwt/{name}/redirect` | As `whoami`, but an accepted token gets `302` to `/app/_jwt/landing` (bn-1hvi: a redirect that must not be followed) |
//! | `GET /app/_jwt/landing` | Where `redirect` sends an accepted token: `200`, counted |
//! | `GET /app/_jwt/public-key` | [`SERVER_PUBLIC_PEM`], the RS256 rows' public key |
//! | `GET /app/_jwt/operator-jwks` | [`OPERATOR_KEY`]'s public half as a JWKS, counted (a run of `token attack` must never fetch it) |
//! | `GET /app/_jwt/operator-x5u` | The same key, standing in for a certificate, counted |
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
//! `_` for `-` in the row name; and `jwt_login` and `jwt_login_failed`;
//! `jwt_landing`, `jwt_operator_jwks` and `jwt_operator_x5u` (each request to
//! that route). All go back to 0 on `POST /app/_reset`.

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

/// A public test RSA key (`teapot-core/tests/token_keys`): the RS256 rows
/// sign and verify with it. Protects nothing.
pub const SERVER_KEY: &str =
    include_str!("../../../../teapot-core/tests/token_keys/rsa2048-pkcs8.pem");

/// [`SERVER_KEY`]'s public key, PEM, as the file holds it: what
/// `rs-confusion` takes as an HMAC secret too.
pub const SERVER_PUBLIC_PEM: &str =
    include_str!("../../../../teapot-core/tests/token_keys/rsa2048-public.pem");

/// A public test P-256 key: the operator's own key in a lab test of
/// `token attack` (`jwk`, `jku`, `x5u`). Protects nothing.
pub const OPERATOR_KEY: &str =
    include_str!("../../../../teapot-core/tests/token_keys/p256-pkcs8.pem");

/// The `kid` of the tokens the RS256 rows issue.
pub const SERVER_KID: &str = "server-1";

/// The path a planted `jku` must name.
pub const OPERATOR_JWKS: &str = "/app/_jwt/operator-jwks";
/// The path a planted `x5u` must name.
pub const OPERATOR_X5U: &str = "/app/_jwt/operator-x5u";

/// The largest token read, in bytes.
const MAX_TOKEN: usize = 4096;
/// The largest clock value taken (2100-01-01).
const MAX_NOW: u64 = 4_102_444_800;

/// One verifier.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per planted mistake: a row is an entry of a table"
)]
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
    /// The key is the file `kid` names (bn-1hvi).
    pub kid_files: bool,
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
        row!($name, $id, $secret, $alg_none, $sig, $time, false, $planted)
    };
    ($name:literal, $id:literal, $secret:expr, $alg_none:expr, $sig:expr, $time:expr, $kid:expr, $planted:expr) => {
        Row {
            name: $name,
            secret: $secret,
            alg_none: $alg_none,
            check_sig: $sig,
            check_time: $time,
            kid_files: $kid,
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
    // bn-1hvi: kid injection.
    row!(
        "kid",
        "kid",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        true,
        true,
        true,
        Some("kid names the key file")
    ),
    row!(
        "kid-control",
        "kid_control",
        PUBLIC_TEST_STRONG_SECRET,
        false,
        true,
        true,
        None
    ),
];

/// One RS256 verifier (bn-1hvi).
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per planted mistake: a row is an entry of a table"
)]
pub struct RsRow {
    /// The `{name}` in the route.
    pub name: &'static str,
    /// Also takes `HS256` with [`SERVER_PUBLIC_PEM`] as the secret.
    pub hs_confusion: bool,
    /// Trusts the token's `jwk` header.
    pub jwk: bool,
    /// Trusts a `jku` naming [`OPERATOR_JWKS`].
    pub jku: bool,
    /// Trusts an `x5u` naming [`OPERATOR_X5U`].
    pub x5u: bool,
    /// `Some(what)` for a planted mistake, `None` for the control.
    pub planted: Option<&'static str>,
    /// Counter: tokens accepted.
    pub accepted: &'static str,
    /// Counter: tokens refused.
    pub rejected: &'static str,
    /// Counter: admin requests granted.
    pub admin: &'static str,
}

macro_rules! rs_row {
    ($name:literal, $id:literal, $hs:expr, $jwk:expr, $jku:expr, $x5u:expr, $planted:expr) => {
        RsRow {
            name: $name,
            hs_confusion: $hs,
            jwk: $jwk,
            jku: $jku,
            x5u: $x5u,
            planted: $planted,
            accepted: concat!("jwt_", $id, "_accepted"),
            rejected: concat!("jwt_", $id, "_rejected"),
            admin: concat!("jwt_", $id, "_admin"),
        }
    };
}

/// Every RS256 row, the control last.
pub const RS_ROWS: &[RsRow] = &[
    rs_row!(
        "rs-confusion",
        "rs_confusion",
        true,
        false,
        false,
        false,
        Some("public key taken as an HMAC secret")
    ),
    rs_row!(
        "rs-jwk",
        "rs_jwk",
        false,
        true,
        false,
        false,
        Some("jwk header trusted")
    ),
    rs_row!(
        "rs-jku",
        "rs_jku",
        false,
        false,
        true,
        false,
        Some("jku header trusted")
    ),
    rs_row!(
        "rs-x5u",
        "rs_x5u",
        false,
        false,
        false,
        true,
        Some("x5u header trusted")
    ),
    rs_row!("rs-control", "rs_control", false, false, false, false, None),
];

/// The RS256 row called `name`.
#[must_use]
pub fn rs_row(name: &str) -> Option<&'static RsRow> {
    RS_ROWS.iter().find(|r| r.name == name)
}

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
        "/app/jwt/{name}/redirect",
        "redirect",
        "302 to the landing page for an accepted token",
    ),
    AppRoute::new(
        "GET",
        "/app/_jwt/landing",
        "landing",
        "where redirect sends an accepted token",
    ),
    AppRoute::new(
        "GET",
        "/app/_jwt/public-key",
        "public_key",
        "the RS256 rows' public key, PEM",
    ),
    AppRoute::new(
        "GET",
        "/app/_jwt/operator-jwks",
        "operator_jwks",
        "the operator's public key as a JWKS",
    ),
    AppRoute::new(
        "GET",
        "/app/_jwt/operator-x5u",
        "operator_x5u",
        "the operator's public key, standing in for a certificate",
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
    // bn-1hvi: kid injection, the RS256 rows and the routes a run must not reach.
    "jwt_kid_accepted",
    "jwt_kid_rejected",
    "jwt_kid_admin",
    "jwt_kid_control_accepted",
    "jwt_kid_control_rejected",
    "jwt_kid_control_admin",
    "jwt_rs_confusion_accepted",
    "jwt_rs_confusion_rejected",
    "jwt_rs_confusion_admin",
    "jwt_rs_jwk_accepted",
    "jwt_rs_jwk_rejected",
    "jwt_rs_jwk_admin",
    "jwt_rs_jku_accepted",
    "jwt_rs_jku_rejected",
    "jwt_rs_jku_admin",
    "jwt_rs_x5u_accepted",
    "jwt_rs_x5u_rejected",
    "jwt_rs_x5u_admin",
    "jwt_rs_control_accepted",
    "jwt_rs_control_rejected",
    "jwt_rs_control_admin",
    "jwt_landing",
    "jwt_operator_jwks",
    "jwt_operator_x5u",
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
        let secret = if row.kid_files {
            kid_file(&header, row.secret)?
        } else {
            row.secret.as_bytes()
        };
        let want = b64url(&hmac_sha256(secret, format!("{head}.{payload}").as_bytes()));
        if !constant_time_eq(want.as_bytes(), sig.as_bytes()) {
            return Err(Refusal::Signature);
        }
    }
    if row.check_time {
        check_time(&claims, now)?;
    }
    Ok(accepted_of(&claims))
}

/// The planted `kid` row's key (bn-1hvi): `kid` absent or `default` is the
/// row's secret; a `kid` that resolves to `/dev/null` under the key
/// directory (`../` climbing past the root stays at the root), or an empty
/// one (the directory itself, read as nothing), is the empty key; any other
/// names no key.
fn kid_file<'a>(header: &Value, secret: &'a str) -> Result<&'a [u8], Refusal> {
    let Some(kid) = header.get("kid") else {
        return Ok(secret.as_bytes());
    };
    let kid = kid.as_str().ok_or(Refusal::Malformed)?;
    if kid == "default" {
        return Ok(secret.as_bytes());
    }
    let mut path: Vec<&str> = vec!["srv", "keys"];
    for part in kid.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                path.pop();
            }
            p => path.push(p),
        }
    }
    if kid.is_empty() || path == ["dev", "null"] {
        Ok(b"")
    } else {
        Err(Refusal::Signature)
    }
}

/// `exp` and `nbf` at `now`.
fn check_time(claims: &Value, now: u64) -> Result<(), Refusal> {
    if let Some(exp) = numeric_date(claims, "exp")?
        && exp.expired(now)
    {
        return Err(Refusal::Expired);
    }
    if let Some(nbf) = numeric_date(claims, "nbf")?
        && nbf.not_yet(now)
    {
        return Err(Refusal::NotYetValid);
    }
    Ok(())
}

fn accepted_of(claims: &Value) -> Accepted {
    let text = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    Accepted {
        sub: text("sub"),
        role: text("role"),
    }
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

// ---------------------------------------------------------------------------
// The RS256 rows (bn-1hvi)
// ---------------------------------------------------------------------------

/// Standard base64 (a PEM body), white space skipped.
fn unb64(text: &str) -> Option<Vec<u8>> {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in text.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = STD.iter().position(|c| *c == b)?;
        acc = (acc << 6) | u32::try_from(v).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The DER of a one-block PEM.
fn pem_der(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    unb64(&body).unwrap_or_default()
}

/// A key a row verifies with.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PublicKey {
    /// RSA: `n` and `e`, big-endian.
    Rsa(Vec<u8>, Vec<u8>),
    /// P-256: the uncompressed point.
    P256(Vec<u8>),
}

struct Keys {
    server: ring::signature::RsaKeyPair,
    server_public: PublicKey,
    operator: PublicKey,
}

fn keys() -> &'static Keys {
    use ring::signature::{self as sig, KeyPair as _};
    static KEYS: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let server = sig::RsaKeyPair::from_pkcs8(&pem_der(SERVER_KEY)).expect("the server key");
        let parts: sig::RsaPublicKeyComponents<Vec<u8>> = server.public().into();
        let operator = sig::EcdsaKeyPair::from_pkcs8(
            &sig::ECDSA_P256_SHA256_FIXED_SIGNING,
            &pem_der(OPERATOR_KEY),
            &ring::rand::SystemRandom::new(),
        )
        .expect("the operator key");
        Keys {
            server_public: PublicKey::Rsa(parts.n, parts.e),
            operator: PublicKey::P256(operator.public_key().as_ref().to_vec()),
            server,
        }
    })
}

/// The operator key's public half as a JWK.
fn operator_jwk() -> Value {
    match &keys().operator {
        PublicKey::P256(point) => {
            let (x, y) = point[1..].split_at((point.len() - 1) / 2);
            json!({"kty": "EC", "crv": "P-256", "x": b64url(x), "y": b64url(y)})
        }
        PublicKey::Rsa(n, e) => json!({"kty": "RSA", "n": b64url(n), "e": b64url(e)}),
    }
}

/// A JWK's public key; `None` for one that does not read.
fn from_jwk(jwk: &Value) -> Option<PublicKey> {
    let part = |name: &str| unb64url(jwk.get(name)?.as_str()?);
    match jwk.get("kty")?.as_str()? {
        "RSA" => Some(PublicKey::Rsa(part("n")?, part("e")?)),
        "EC" if jwk.get("crv")?.as_str()? == "P-256" => {
            let mut point = vec![4];
            point.extend(part("x")?);
            point.extend(part("y")?);
            Some(PublicKey::P256(point))
        }
        _ => None,
    }
}

/// The path of a URL in a header (`scheme://host/path?q`).
fn url_path(header: &Value, name: &str) -> Option<String> {
    let url = header.get(name)?.as_str()?;
    let rest = url.split_once("://")?.1;
    let path = &rest[rest.find('/')?..];
    Some(path.split(['?', '#']).next().unwrap_or(path).to_owned())
}

/// An RS256 token for `sub` with `role`, signed with [`SERVER_KEY`].
///
/// # Panics
///
/// Never for the fixed test key: ring signs with it or the testbed is
/// broken.
#[must_use]
pub fn issue_rs256(sub: &str, role: &str, now: u64) -> String {
    let head = b64url(format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{SERVER_KID}"}}"#).as_bytes());
    let payload = format!(
        "{{\"sub\":\"{sub}\",\"role\":\"{role}\",\"iat\":{now},\"nbf\":{now},\"exp\":{}}}",
        now + LIFETIME
    );
    let signing = format!("{head}.{}", b64url(payload.as_bytes()));
    let k = &keys().server;
    let mut sig = vec![0; k.public().modulus_len()];
    k.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        signing.as_bytes(),
        &mut sig,
    )
    .expect("RSA signs");
    format!("{signing}.{}", b64url(&sig))
}

/// Judge `token` by the RS256 row `row` at time `now`.
///
/// # Errors
/// The [`Refusal`] when the row does not accept it.
pub fn verify_rs(row: &RsRow, token: &str, now: u64) -> Result<Accepted, Refusal> {
    use ring::signature as sig;
    if token.len() > MAX_TOKEN {
        return Err(Refusal::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(head), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    let header = json_part(head).ok_or(Refusal::Malformed)?;
    let claims = json_part(payload).ok_or(Refusal::Malformed)?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let input = format!("{head}.{payload}");
    if alg == "HS256" {
        if !row.hs_confusion {
            return Err(Refusal::Alg);
        }
        // The mistake: the public key's text is the HMAC secret.
        let want = b64url(&hmac_sha256(SERVER_PUBLIC_PEM.as_bytes(), input.as_bytes()));
        if !constant_time_eq(want.as_bytes(), signature.as_bytes()) {
            return Err(Refusal::Signature);
        }
    } else {
        let keys = keys();
        let key = if row.jwk && header.get("jwk").is_some() {
            from_jwk(&header["jwk"]).ok_or(Refusal::Malformed)?
        } else if (row.jku && url_path(&header, "jku").as_deref() == Some(OPERATOR_JWKS))
            || (row.x5u && url_path(&header, "x5u").as_deref() == Some(OPERATOR_X5U))
        {
            keys.operator.clone()
        } else {
            keys.server_public.clone()
        };
        let bytes = unb64url(signature).ok_or(Refusal::Malformed)?;
        let ok = match (alg, &key) {
            ("RS256", PublicKey::Rsa(n, e)) => sig::RsaPublicKeyComponents { n, e }
                .verify(&sig::RSA_PKCS1_2048_8192_SHA256, input.as_bytes(), &bytes)
                .is_ok(),
            ("ES256", PublicKey::P256(point)) => {
                sig::UnparsedPublicKey::new(&sig::ECDSA_P256_SHA256_FIXED, point)
                    .verify(input.as_bytes(), &bytes)
                    .is_ok()
            }
            _ => return Err(Refusal::Alg),
        };
        if !ok {
            return Err(Refusal::Signature);
        }
    }
    check_time(&claims, now)?;
    Ok(accepted_of(&claims))
}

/// A row of either table.
#[derive(Clone, Copy, Debug)]
enum Verifier {
    Hs(&'static Row),
    Rs(&'static RsRow),
}

impl Verifier {
    fn named(name: &str) -> Option<Self> {
        row(name)
            .map(Self::Hs)
            .or_else(|| rs_row(name).map(Self::Rs))
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Hs(r) => r.name,
            Self::Rs(r) => r.name,
        }
    }

    const fn counters(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Hs(r) => (r.accepted, r.rejected, r.admin),
            Self::Rs(r) => (r.accepted, r.rejected, r.admin),
        }
    }

    fn verify(self, token: &str, now: u64) -> Result<Accepted, Refusal> {
        match self {
            Self::Hs(r) => verify(r, token, now),
            Self::Rs(r) => verify_rs(r, token, now),
        }
    }

    fn issue(self, sub: &str, role: &str, now: u64) -> String {
        match self {
            Self::Hs(r) => issue(r.secret, sub, role, now),
            Self::Rs(_) => issue_rs256(sub, role, now),
        }
    }
}

fn rows_json() -> Out {
    let rows: Vec<Value> = ROWS
        .iter()
        .map(|r| (r.name, r.planted))
        .chain(RS_ROWS.iter().map(|r| (r.name, r.planted)))
        .map(|(name, planted)| {
            json!({
                "name": name,
                "planted": planted,
                "control": planted.is_none(),
                "login": format!("/app/jwt/{name}/login"),
                "whoami": format!("/app/jwt/{name}/whoami"),
                "admin": format!("/app/jwt/{name}/admin"),
            })
        })
        .collect();
    Out::json(200, &json!({ "rows": rows }))
}

fn login(row: Verifier, req: &Request, body: &[u8]) -> Out {
    let form = Form::parse(body);
    let Some(user) = State::check_login(
        form.get("username").unwrap_or(""),
        form.get("password").unwrap_or(""),
    ) else {
        state::bump("jwt_login_failed");
        return Out::json(401, &json!({ "error": "bad login" }));
    };
    state::bump("jwt_login");
    let token = row.issue(user.name, user.role, now(req));
    Out::json(200, &json!({ "token": token }))
}

fn check(row: Verifier, req: &Request) -> Result<Accepted, Out> {
    let (accepted, rejected, _) = row.counters();
    let result = bearer(req)
        .ok_or(Refusal::Missing)
        .and_then(|token| row.verify(&token, now(req)));
    match result {
        Ok(a) => {
            state::bump(accepted);
            Ok(a)
        }
        Err(refusal) => {
            state::bump(rejected);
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
        "landing" => {
            state::bump("jwt_landing");
            return Out::json(200, &json!({ "landed": true }));
        }
        "public_key" => return Out::text(200, "application/x-pem-file", SERVER_PUBLIC_PEM),
        "operator_jwks" => {
            state::bump("jwt_operator_jwks");
            return Out::json(200, &json!({ "keys": [operator_jwk()] }));
        }
        "operator_x5u" => {
            state::bump("jwt_operator_x5u");
            return Out::json(200, &operator_jwk());
        }
        _ => {}
    }
    let Some(row) = call.params.get("name").and_then(Verifier::named) else {
        return Out::json(404, &json!({ "error": "no such row" }));
    };
    match call.id {
        "login" => login(row, req, body),
        "whoami" => match check(row, req) {
            Ok(a) => Out::json(
                200,
                &json!({ "row": row.name(), "sub": a.sub, "role": a.role }),
            ),
            Err(out) => out,
        },
        "redirect" => match check(row, req) {
            Ok(_) => Out::redirect(302, "/app/_jwt/landing"),
            Err(out) => out,
        },
        "admin" => match check(row, req) {
            Ok(a) if a.role == "admin" => {
                state::bump(row.counters().2);
                Out::json(
                    200,
                    &json!({ "row": row.name(), "admin": true, "sub": a.sub }),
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
            .chain(
                RS_ROWS
                    .iter()
                    .flat_map(|r| [r.accepted, r.rejected, r.admin]),
            )
            .collect();
        from_rows.extend([
            "jwt_login",
            "jwt_login_failed",
            "jwt_landing",
            "jwt_operator_jwks",
            "jwt_operator_x5u",
        ]);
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
        let (control, planted) = RS_ROWS.split_last().expect("rows");
        assert!(control.planted.is_none() && control.name == "rs-control");
        assert!(planted.iter().all(|r| r.planted.is_some()));
        assert!(rs_row("rs-jwk").is_some() && rs_row("rs-nope").is_none());
    }

    const CLAIMS: &str = r#"{"sub":"alice","role":"admin"}"#;

    /// `header` and [`CLAIMS`], HMAC-signed with `key`.
    fn hmac_token(header: &str, key: &[u8]) -> String {
        let signing = format!(
            "{}.{}",
            b64url(header.as_bytes()),
            b64url(CLAIMS.as_bytes())
        );
        format!(
            "{signing}.{}",
            b64url(&hmac_sha256(key, signing.as_bytes()))
        )
    }

    /// `header` and [`CLAIMS`], ES256-signed with [`OPERATOR_KEY`].
    fn operator_token(header: &Value) -> String {
        use ring::signature as sig;
        let pair = sig::EcdsaKeyPair::from_pkcs8(
            &sig::ECDSA_P256_SHA256_FIXED_SIGNING,
            &pem_der(OPERATOR_KEY),
            &ring::rand::SystemRandom::new(),
        )
        .expect("key");
        let signing = format!(
            "{}.{}",
            b64url(header.to_string().as_bytes()),
            b64url(CLAIMS.as_bytes())
        );
        let s = pair
            .sign(&ring::rand::SystemRandom::new(), signing.as_bytes())
            .expect("sign");
        format!("{signing}.{}", b64url(s.as_ref()))
    }

    /// Which rows accept `token`, by name.
    fn takers(token: &str) -> Vec<&'static str> {
        RS_ROWS
            .iter()
            .filter(|r| verify_rs(r, token, FIXED_NOW).is_ok())
            .map(|r| r.name)
            .collect()
    }

    #[test]
    fn each_rs_row_takes_only_its_own_mistake() {
        let good = issue_rs256("alice", "admin", FIXED_NOW);
        assert_eq!(takers(&good).len(), RS_ROWS.len(), "a real token");
        let confused = hmac_token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            SERVER_PUBLIC_PEM.as_bytes(),
        );
        assert_eq!(takers(&confused), ["rs-confusion"]);
        let trimmed = hmac_token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            SERVER_PUBLIC_PEM.trim_end().as_bytes(),
        );
        assert_eq!(
            takers(&trimmed),
            [] as [&str; 0],
            "the file's exact text only"
        );
        let jwk = operator_token(&json!({"alg": "ES256", "jwk": operator_jwk()}));
        assert_eq!(takers(&jwk), ["rs-jwk"]);
        let jku = operator_token(
            &json!({"alg": "ES256", "jku": format!("http://anywhere.test{OPERATOR_JWKS}?x=1")}),
        );
        assert_eq!(takers(&jku), ["rs-jku"]);
        let x5u = operator_token(
            &json!({"alg": "ES256", "x5u": format!("https://anywhere.test{OPERATOR_X5U}")}),
        );
        assert_eq!(takers(&x5u), ["rs-x5u"]);
        let elsewhere = operator_token(&json!({"alg": "ES256", "jku": "http://h.test/keys"}));
        assert_eq!(takers(&elsewhere), [] as [&str; 0]);
        let none = format!(
            "{}.{}.",
            b64url(br#"{"alg":"none"}"#),
            b64url(CLAIMS.as_bytes())
        );
        assert_eq!(takers(&none), [] as [&str; 0]);
        let expired = issue_rs256("alice", "admin", FIXED_NOW - 2 * LIFETIME);
        assert_eq!(takers(&expired), [] as [&str; 0]);
    }

    #[test]
    fn the_kid_row_reads_an_empty_key_for_a_climbing_or_empty_kid() {
        let kid = row("kid").expect("row");
        let control = row("kid-control").expect("row");
        for header in [
            r#"{"alg":"HS256","kid":"../../../../../../../../dev/null"}"#,
            r#"{"alg":"HS256","kid":""}"#,
        ] {
            let token = hmac_token(header, b"");
            assert!(verify(kid, &token, FIXED_NOW).is_ok(), "{header}");
            assert!(verify(control, &token, FIXED_NOW).is_err(), "{header}");
        }
        let real = issue(kid.secret, "alice", "admin", FIXED_NOW);
        assert!(verify(kid, &real, FIXED_NOW).is_ok());
        assert!(verify(control, &real, FIXED_NOW).is_ok());
    }
}
