//! The known JWT forgeries `token attack` sends (plan 9.14): `alg: none`,
//! the signature removed, an RSA or EC public key used as an HMAC secret,
//! `kid` injection, an expired `exp`, and `jwk`, `jku` and `x5u` headers.
//!
//! Owner: bn-1hvi (notes/m6-5-layout.md). Pure functions: every token is
//! built here from the token given, with [`super::sign::make`] (the edit and
//! sign code of `token edit` and `token sign`) and ring's HMAC; nothing is
//! fetched or sent. The engine sends them (`teapot_engine::token_attack`).
//!
//! # The cases
//!
//! [`CASES`] is the whole set, in order. [`cases`] builds each case the
//! material allows and says why it skips each other one ([`Skip`]):
//!
//! | Case | Token | Needs |
//! |---|---|---|
//! | `alg:none`, `alg:None`, `alg:NONE`, `alg:nOnE` | `alg` set to that word, the signature segment empty | |
//! | `signature-removed` | the header and claims as given, the signature segment empty | |
//! | `key-confusion` | `alg` set to the `HS*` of the same hash size, signed with HMAC using the public key's text as given as the secret | `--public-key`, a token of an `RS*`, `PS*` or `ES*` `alg` |
//! | `key-confusion:newline` | as `key-confusion`, the key's text with one `\n` added | as above |
//! | `kid:traversal` | `alg` `HS256`, `kid` [`KID_TRAVERSAL`], signed with HMAC using an empty secret | |
//! | `kid:empty` | `alg` `HS256`, `kid` the empty string, signed with HMAC using an empty secret | |
//! | `exp:expired` | `exp` set to [`EXPIRED_AT`], signed with the token's own `alg` and `--key` | `--key` (the key the server signs with) |
//! | `jwk` | a `jwk` header holding the public half of `--own-key`, signed with it | `--own-key` (an RSA or EC private key) |
//! | `jku` | a `jku` header naming `--jku`, signed with `--own-key` | `--own-key`, `--jku` |
//! | `x5u` | an `x5u` header naming `--x5u`, signed with `--own-key` | `--own-key`, `--x5u` |
//!
//! # Controls
//!
//! The valid control is the token as given. The invalid control
//! ([`invalid_control`]) is the same header and claims with every byte of
//! the signature changed (a signature of 32 bytes for a token that has
//! none), so a verifier that checks signatures refuses it.
//!
//! # The oracle
//!
//! [`Oracle`] says whether an answer accepted the token: the operator's
//! status, body or header match, or the status class of the reference
//! flow's own answer. Every condition given must hold. There is no
//! heuristic.
//!
//! # Placing a token
//!
//! [`place`] puts a forged token where the original is in a request: every
//! copy of the original's exact text in a header value or in the request
//! target. A token only in the body, or only in an encoded form, is not
//! placed; the engine refuses a request that still holds the token after
//! that (`super::select::left_in`).
//!
//! # Secrets
//!
//! Every token made here is a credential, and so are the keys. [`Case`] and
//! [`Material`] keep them out of `Debug`; no error holds one.
//! [`maskable`] gives the parts of a secret the literal masker
//! (`crate::redact::literal`) can hold, so the engine registers them
//! before a byte is sent.

use std::fmt;

use ring::hmac;
use thiserror::Error;

use super::sign::{self, Alg, Change, Family, Key, KeyError, MakeError, Signing, Target};
use super::{MAX_TOKEN_TEXT, Part, TokenError};
use crate::codec_text::b64;
use crate::flow::{Headers, Request, WireBytes};

/// The `kid` of `kid:traversal`: enough `../` to reach the root from any
/// key directory, then `/dev/null`, a file every Unix host has and that
/// reads as empty.
pub const KID_TRAVERSAL: &str = "../../../../../../../../../../../../dev/null";

/// The `exp` of `exp:expired`: 2000-01-01T00:00:00Z.
pub const EXPIRED_AT: i64 = 946_684_800;

/// The size of the made-up signature of an invalid control for a token
/// that has none.
const MADE_UP_SIGNATURE: usize = 32;

/// One case of [`CASES`]: its name, the check its finding is, what it
/// tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaseInfo {
    /// The case's name, as `--plan` lists it.
    pub name: &'static str,
    /// The finding's check, `token.<id>`: the variants of one mistake share
    /// one.
    pub check: &'static str,
    /// The mistake an accepted case shows.
    pub mistake: &'static str,
}

const fn info(name: &'static str, check: &'static str, mistake: &'static str) -> CaseInfo {
    CaseInfo {
        name,
        check,
        mistake,
    }
}

const NONE_MISTAKE: &str = "the verifier accepts a token whose alg is none, which has no signature";
const CONFUSION_MISTAKE: &str = "the verifier takes the alg from the token and checks an HS* signature with its RSA or EC public key as the HMAC secret, so anyone with the public key can sign";
const KID_MISTAKE: &str = "the verifier reads the key from a file or record the token's kid names, so a kid that names an empty file or no key lets a token signed with an empty secret through";
const HEADER_KEY: &str = "the verifier takes the key to check the signature with from the token itself, so a token signed with any key is accepted";

/// Every case, in the order a run sends them.
pub const CASES: &[CaseInfo] = &[
    info("alg:none", "token.alg-none", NONE_MISTAKE),
    info("alg:None", "token.alg-none", NONE_MISTAKE),
    info("alg:NONE", "token.alg-none", NONE_MISTAKE),
    info("alg:nOnE", "token.alg-none", NONE_MISTAKE),
    info(
        "signature-removed",
        "token.signature-not-checked",
        "the verifier accepts a token whose signature segment is empty",
    ),
    info("key-confusion", "token.key-confusion", CONFUSION_MISTAKE),
    info(
        "key-confusion:newline",
        "token.key-confusion",
        CONFUSION_MISTAKE,
    ),
    info("kid:traversal", "token.kid-injection", KID_MISTAKE),
    info("kid:empty", "token.kid-injection", KID_MISTAKE),
    info(
        "exp:expired",
        "token.expired-accepted",
        "the verifier accepts a token whose exp has passed",
    ),
    info("jwk", "token.jwk-trusted", HEADER_KEY),
    info(
        "jku",
        "token.jku-trusted",
        "the verifier fetches the key from the URL the token's jku names",
    ),
    info(
        "x5u",
        "token.x5u-trusted",
        "the verifier fetches the certificate from the URL the token's x5u names",
    ),
];

/// The [`CaseInfo`] of `name`.
#[must_use]
pub fn case_info(name: &str) -> Option<&'static CaseInfo> {
    CASES.iter().find(|c| c.name == name)
}

/// Why a case is not built (kebab-case, stable).
pub mod skips {
    /// `key-confusion`: no `--public-key`.
    pub const NEEDS_PUBLIC_KEY: &str = "needs-public-key";
    /// `key-confusion`: the token's `alg` is not `RS*`, `PS*` or `ES*`.
    pub const NOT_ASYMMETRIC: &str = "not-asymmetric";
    /// `key-confusion:newline`: the key text already ends with a newline.
    pub const SAME_AS_GIVEN: &str = "same-as-given";
    /// `exp:expired`: no `--key`.
    pub const NEEDS_KEY: &str = "needs-key";
    /// `jwk`, `jku`, `x5u`: no `--own-key`.
    pub const NEEDS_OWN_KEY: &str = "needs-own-key";
    /// `jku`: no `--jku`.
    pub const NEEDS_JKU: &str = "needs-jku";
    /// `x5u`: no `--x5u`.
    pub const NEEDS_X5U: &str = "needs-x5u";
}

/// A case built: its token is a credential.
#[derive(Clone, PartialEq, Eq)]
pub struct Case {
    /// Which case.
    pub info: &'static CaseInfo,
    /// The forged token's text: a credential, never logged.
    pub token: String,
    /// The URL its header names (`jku`, `x5u`); the engine checks it
    /// against the scope before the case is sent.
    pub key_url: Option<String>,
}

impl fmt::Debug for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Case")
            .field("name", &self.info.name)
            .field("token", &"<redacted>")
            .field("key_url", &self.key_url)
            .finish()
    }
}

/// A case not built, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Skip {
    /// Which case.
    pub info: &'static CaseInfo,
    /// A [`skips`] word.
    pub reason: &'static str,
}

/// What the operator gave besides the token. Every key is a secret;
/// `Debug` shows only which are given.
#[derive(Clone, Copy, Default)]
pub struct Material<'a> {
    /// `--public-key`: the server's RSA or EC public key, PEM text.
    pub public_key: Option<&'a str>,
    /// `--key`: the key the server signs with (an HMAC secret or a PEM
    /// private key).
    pub key: Option<&'a str>,
    /// `--own-key`: the operator's own RSA or EC private key, PEM.
    pub own_key: Option<&'a str>,
    /// `--jku`: the URL of the operator's key set.
    pub jku: Option<&'a str>,
    /// `--x5u`: the URL of the operator's certificate.
    pub x5u: Option<&'a str>,
}

impl fmt::Debug for Material<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Material")
            .field("public_key", &self.public_key.is_some())
            .field("key", &self.key.is_some())
            .field("own_key", &self.own_key.is_some())
            .field("jku", &self.jku)
            .field("x5u", &self.x5u)
            .finish()
    }
}

/// Why the cases cannot be built. No variant holds a byte of a token or a
/// key. No message has a `key:` label: the log masker reads the word after
/// one as a secret.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttackError {
    /// The token given is not one this workbench edits.
    #[error("{0}")]
    Token(MakeError),
    /// `--public-key` is not an RSA or EC public key in PEM.
    #[error("--public-key {0}")]
    PublicKey(&'static str),
    /// `--key` does not sign the token's `alg`.
    #[error("--key does not fit the token ({0})")]
    Key(MakeError),
    /// `--own-key` is not an RSA or EC private key.
    #[error("--own-key cannot sign ({0})")]
    OwnKey(KeyError),
    /// A case could not be built (why, never a value).
    #[error("case {name}: {error}")]
    Case {
        /// The case.
        name: &'static str,
        /// What went wrong.
        error: MakeError,
    },
}

/// The segments of `text`: `(header, claims, signature)`.
fn segments(text: &str) -> Result<(&str, &str, &str), MakeError> {
    let mut parts = text.trim().split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(c), Some(s), None) => Ok((h, c, s)),
        _ => Err(TokenError::Segments {
            found: text.trim().split('.').count(),
        }
        .into()),
    }
}

/// `text` with `changes` and no signing; then `header.claims.`, the
/// signature segment empty.
fn unsigned(text: &str, changes: &[Change<'_>]) -> Result<String, MakeError> {
    let made = sign::make(text, changes, None)?;
    let (h, c, _) = segments(&made.text)?;
    Ok(format!("{h}.{c}."))
}

/// `header.claims.` (from [`unsigned`]) signed with HMAC under `secret`.
fn hmac_signed(unsigned: &str, alg: Alg, secret: &[u8]) -> Result<String, MakeError> {
    let algorithm = match alg {
        Alg::Hs256 => hmac::HMAC_SHA256,
        Alg::Hs384 => hmac::HMAC_SHA384,
        _ => hmac::HMAC_SHA512,
    };
    let input = unsigned.strip_suffix('.').unwrap_or(unsigned);
    let tag = hmac::sign(&hmac::Key::new(algorithm, secret), input.as_bytes());
    let sig = b64::encode(tag.as_ref(), true, MAX_TOKEN_TEXT).map_err(|_| MakeError::TooLarge {
        what: "token",
        max: MAX_TOKEN_TEXT,
    })?;
    let token = format!("{input}.{sig}");
    if token.len() > MAX_TOKEN_TEXT {
        return Err(MakeError::TooLarge {
            what: "token",
            max: MAX_TOKEN_TEXT,
        });
    }
    Ok(token)
}

/// The `HS*` of the same hash size as an asymmetric `alg`.
const fn hmac_twin(alg: Alg) -> Option<Alg> {
    match alg {
        Alg::Rs256 | Alg::Ps256 | Alg::Es256 => Some(Alg::Hs256),
        Alg::Rs384 | Alg::Ps384 | Alg::Es384 => Some(Alg::Hs384),
        Alg::Rs512 | Alg::Ps512 => Some(Alg::Hs512),
        Alg::Hs256 | Alg::Hs384 | Alg::Hs512 => None,
    }
}

/// A JSON string literal of `text`.
fn quoted(text: &str) -> String {
    serde_json::Value::String(text.to_owned()).to_string()
}

/// Checks `--public-key`: one PEM block of a public key or a certificate,
/// never a private key.
fn public_key(text: &str) -> Result<(), AttackError> {
    let trimmed = text.trim();
    if trimmed.contains("PRIVATE KEY") {
        return Err(AttackError::PublicKey(
            "is a private key; give the server's public key (PEM), which is all the case uses",
        ));
    }
    let labelled = [
        "-----BEGIN PUBLIC KEY-----",
        "-----BEGIN RSA PUBLIC KEY-----",
        "-----BEGIN EC PUBLIC KEY-----",
        "-----BEGIN CERTIFICATE-----",
    ]
    .iter()
    .any(|begin| trimmed.starts_with(begin));
    // A BEGIN line, at least one line of key, an END line.
    if !labelled || !trimmed.ends_with("-----") || trimmed.lines().count() < 3 {
        return Err(AttackError::PublicKey(
            "is not a PEM public key: give the server's RSA or EC public key as PEM (BEGIN PUBLIC KEY)",
        ));
    }
    Ok(())
}

/// `--own-key` read as an RSA or EC private key: the first of `RS256`,
/// `ES256` and `ES384` it is a key for.
fn own_key(text: &str) -> Result<Key, AttackError> {
    let mut first = None;
    for alg in [Alg::Rs256, Alg::Es256, Alg::Es384] {
        match Key::new(alg, text) {
            Ok(key) => return Ok(key),
            Err(e) if e.is_mismatch() => {
                first.get_or_insert(e);
            }
            Err(e) => return Err(AttackError::OwnKey(e)),
        }
    }
    Err(AttackError::OwnKey(first.unwrap_or(KeyError::Empty)))
}

/// Builds every case `material` allows on the token `text`, in [`CASES`]
/// order, and says why it skips each other one.
///
/// # Errors
///
/// [`AttackError`]: the token is not one this workbench edits, or a key
/// given cannot be used. No error holds a byte of the token or a key.
pub fn cases(text: &str, material: &Material<'_>) -> Result<(Vec<Case>, Vec<Skip>), AttackError> {
    let jwt = super::decode(text).map_err(|e| AttackError::Token(e.into()))?;
    if super::unsupported_header(&jwt.header) {
        return Err(AttackError::Token(MakeError::UnsupportedHeader));
    }
    let token_alg = jwt.alg().and_then(|a| Alg::parse(a).ok());
    if let Some(pem) = material.public_key {
        public_key(pem)?;
    }
    let own = material.own_key.map(own_key).transpose()?;
    let mut built = Vec::new();
    let mut skipped = Vec::new();
    for info in CASES {
        let made = build(info, text, token_alg, material, own.as_ref()).map_err(|error| {
            AttackError::Case {
                name: info.name,
                error,
            }
        });
        match made {
            Ok(Built::Case(token, key_url)) => built.push(Case {
                info,
                token,
                key_url,
            }),
            Ok(Built::Skip(reason)) => skipped.push(Skip { info, reason }),
            // `--key` is the token's own key: a refusal is about it.
            Err(AttackError::Case {
                name: "exp:expired",
                error,
            }) => {
                return Err(AttackError::Key(error));
            }
            Err(e) => return Err(e),
        }
    }
    Ok((built, skipped))
}

enum Built {
    Case(String, Option<String>),
    Skip(&'static str),
}

fn build(
    info: &CaseInfo,
    text: &str,
    token_alg: Option<Alg>,
    material: &Material<'_>,
    own: Option<&Key>,
) -> Result<Built, MakeError> {
    let header = |path, value| Change::Set {
        target: Target::Header,
        path,
        value,
    };
    let case = |token| Ok(Built::Case(token, None));
    match info.name {
        name if name.starts_with("alg:") => {
            let word = quoted(&name["alg:".len()..]);
            case(unsigned(text, &[header("/alg", &word)])?)
        }
        "signature-removed" => case(unsigned(text, &[])?),
        "key-confusion" | "key-confusion:newline" => {
            let Some(pem) = material.public_key else {
                return Ok(Built::Skip(skips::NEEDS_PUBLIC_KEY));
            };
            let Some(hs) = token_alg.and_then(hmac_twin) else {
                return Ok(Built::Skip(skips::NOT_ASYMMETRIC));
            };
            let secret = if info.name == "key-confusion" {
                pem.to_owned()
            } else if pem.ends_with('\n') {
                return Ok(Built::Skip(skips::SAME_AS_GIVEN));
            } else {
                format!("{pem}\n")
            };
            let base = unsigned(text, &[header("/alg", &quoted(hs.name()))])?;
            case(hmac_signed(&base, hs, secret.as_bytes())?)
        }
        "kid:traversal" | "kid:empty" => {
            let kid = if info.name == "kid:traversal" {
                quoted(KID_TRAVERSAL)
            } else {
                quoted("")
            };
            let hs = quoted(Alg::Hs256.name());
            let base = unsigned(text, &[header("/alg", &hs), header("/kid", &kid)])?;
            case(hmac_signed(&base, Alg::Hs256, b"")?)
        }
        "exp:expired" => {
            let Some(key) = material.key else {
                return Ok(Built::Skip(skips::NEEDS_KEY));
            };
            let exp = EXPIRED_AT.to_string();
            let change = Change::Set {
                target: Target::Claims,
                path: "/exp",
                value: &exp,
            };
            let signing = Signing { alg: None, key };
            case(sign::make(text, &[change], Some(signing))?.text)
        }
        "jwk" | "jku" | "x5u" => {
            let Some(own) = own else {
                return Ok(Built::Skip(skips::NEEDS_OWN_KEY));
            };
            let (path, value, url) = match info.name {
                "jwk" => {
                    let jwk = own.public_jwk().ok_or(MakeError::Signing)?;
                    ("/jwk", jwk.to_string(), None)
                }
                "jku" => {
                    let Some(url) = material.jku else {
                        return Ok(Built::Skip(skips::NEEDS_JKU));
                    };
                    ("/jku", quoted(url), Some(url.to_owned()))
                }
                _ => {
                    let Some(url) = material.x5u else {
                        return Ok(Built::Skip(skips::NEEDS_X5U));
                    };
                    ("/x5u", quoted(url), Some(url.to_owned()))
                }
            };
            let made = sign_with(text, &[header(path, &value)], own)?;
            Ok(Built::Case(made, url))
        }
        _ => Err(MakeError::Signing),
    }
}

/// `text` with `changes`, signed with `key` (already read).
fn sign_with(text: &str, changes: &[Change<'_>], key: &Key) -> Result<String, MakeError> {
    // `make` reads the key from text; it was read once already to choose
    // its algorithm, and the header's `alg` becomes that algorithm.
    let alg = key.alg();
    let unsigned = unsigned(
        text,
        &[
            changes,
            &[Change::Set {
                target: Target::Header,
                path: "/alg",
                value: &quoted(alg.name()),
            }],
        ]
        .concat(),
    )?;
    let input = unsigned.strip_suffix('.').unwrap_or(&unsigned);
    let sig = key.sign(input.as_bytes())?;
    let sig = b64::encode(&sig, true, MAX_TOKEN_TEXT).map_err(|_| MakeError::TooLarge {
        what: "token",
        max: MAX_TOKEN_TEXT,
    })?;
    let token = format!("{input}.{sig}");
    super::decode(&token)?;
    Ok(token)
}

/// The invalid control: `text`'s header and claims with every byte of the
/// signature changed, or a made-up signature for a token that has none.
///
/// # Errors
///
/// [`MakeError`] when `text` is not a token this workbench edits.
pub fn invalid_control(text: &str) -> Result<String, MakeError> {
    super::decode(text)?;
    let (h, c, s) = segments(text)?;
    let bytes = if s.is_empty() {
        vec![0x5a; MADE_UP_SIGNATURE]
    } else {
        let (bytes, _) = b64::decode(s, MAX_TOKEN_TEXT).map_err(|_| TokenError::Base64 {
            part: Part::Signature,
            reason: "the signature is not base64url",
        })?;
        bytes.into_iter().map(|b| !b).collect()
    };
    let sig = b64::encode(&bytes, true, MAX_TOKEN_TEXT).map_err(|_| MakeError::TooLarge {
        what: "token",
        max: MAX_TOKEN_TEXT,
    })?;
    Ok(format!("{h}.{c}.{sig}"))
}

/// The non-token control: base64url text as long as `text`, with no dot,
/// so no verifier can read it as a JWT. Fresh random bytes each call;
/// `None` when the system gives none.
#[must_use]
pub fn non_token_control(text: &str) -> Option<String> {
    use ring::rand::SecureRandom as _;
    let mut random = vec![0_u8; text.len().max(MIN_PART)];
    ring::rand::SystemRandom::new().fill(&mut random).ok()?;
    Some(non_token_of(&random))
}

/// `random` as base64url characters, one per byte (64 divides 256, so each
/// character is as likely as any other).
#[must_use]
pub fn non_token_of(random: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    random
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect()
}

/// The family of the key a token's `alg` takes, if it is one signed here.
#[must_use]
pub fn family(alg: Option<&str>) -> Option<Family> {
    alg.and_then(|a| Alg::parse(a).ok()).map(Alg::family)
}

/// A request with a token put in place of another.
#[derive(Clone)]
pub struct Placed {
    /// The request.
    pub request: Request,
    /// Copies replaced.
    pub count: usize,
}

impl fmt::Debug for Placed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Placed({} copies, <redacted>)", self.count)
    }
}

fn replace_all(haystack: &[u8], from: &[u8], to: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(haystack.len());
    let mut count = 0;
    let mut rest = haystack;
    while let Some(at) = memchr::memmem::find(rest, from) {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(to);
        rest = &rest[at + from.len()..];
        count += 1;
    }
    out.extend_from_slice(rest);
    (out, count)
}

/// `request` with `original`'s exact text replaced by `forged`.
///
/// Every copy in a header value or in the request target is replaced.
/// Header names, the body and encoded copies are left as they are:
/// [`Placed::count`] says how many copies were replaced.
#[must_use]
pub fn place(request: &Request, original: &str, forged: &str) -> Placed {
    let (from, to) = (original.as_bytes(), forged.as_bytes());
    let mut out = request.clone();
    let mut count = 0;
    if from.is_empty() {
        return Placed {
            request: out,
            count,
        };
    }
    let mut headers = Headers::with_capacity(request.headers.len());
    for h in &request.headers {
        let (value, n) = replace_all(h.value(), from, to);
        count += n;
        headers.push(h.name().to_vec(), value);
    }
    out.headers = headers;
    if let Some(line) = out.line.as_mut() {
        let (target, n) = replace_all(line.target.as_bytes(), from, to);
        count += n;
        line.target = WireBytes(target);
    }
    // The stored head is the received request's; the forged one is written
    // from its fields.
    out.raw_head = WireBytes::default();
    Placed {
        request: out,
        count,
    }
}

/// The header fields that name a key URL a verifier may fetch.
pub const KEY_URL_FIELDS: &[&str] = &["jku", "x5u"];

/// Every key URL a token's header names, `jku` first.
///
/// Each [`KEY_URL_FIELDS`] member, as the strict reader reads the header
/// (JSON escapes undone, so `"\u006aku"` is `jku`; a key twice refused).
/// Text that is not a token (no dot) names none.
///
/// # Errors
///
/// The field that cannot be checked: one that is not a string, or
/// `header` when the header cannot be read at all. A caller treats either
/// as off-scope: a URL it cannot read is never taken as in scope.
pub fn key_urls(text: &str) -> Result<Vec<(&'static str, String)>, &'static str> {
    let Some((head, _)) = text.split_once('.') else {
        return Ok(Vec::new());
    };
    let header = super::object(Part::Header, head).map_err(|_| "header")?;
    let mut out = Vec::new();
    for &field in KEY_URL_FIELDS {
        match header.get(field) {
            None => {}
            Some(serde_json::Value::String(url)) => out.push((field, url.clone())),
            Some(_) => return Err(field),
        }
    }
    Ok(out)
}

/// What the masker is given for a token found in a flow.
///
/// Its text, and its claims and signature segments on their own, so a copy
/// with its dots encoded (`%2E`, `\u002e`) is masked too. The header
/// segment is not one:
/// it is the same in many tokens (`{"alg":"HS256","typ":"JWT"}`) and
/// names no one. A segment shorter than the masker's least is left out
/// ([`maskable`] drops it).
#[must_use]
pub fn token_masks(text: &str) -> Vec<&str> {
    let mut out = vec![text];
    out.extend(text.split('.').skip(1).filter(|s| s.len() >= MIN_PART));
    out
}

/// The parts of `secret` the literal masker can hold.
///
/// Each run of printable ASCII without a quote or a backslash
/// (`crate::redact::literal`) of at least [`MIN_PART`] bytes, cut into
/// pieces of at most [`MAX_PART`] bytes, none shorter than [`MIN_PART`]. A
/// run shorter than that (a PEM line's last few characters, a `-----BEGIN`
/// banner) is not one; [`unmaskable`] counts its bytes.
#[must_use]
pub fn maskable(secret: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    for run in secret.split(|b| !maskable_byte(*b)) {
        if run.len() < MIN_PART {
            continue;
        }
        // Equal pieces, each MIN_PART..=MAX_PART bytes.
        let pieces = run.len().div_ceil(MAX_PART);
        let size = run.len().div_ceil(pieces);
        let mut rest = run;
        while !rest.is_empty() {
            let take = if rest.len() < size + MIN_PART {
                rest.len()
            } else {
                size
            };
            let (piece, tail) = rest.split_at(take);
            parts.push(piece);
            rest = tail;
        }
    }
    parts
}

/// Bytes of `secret` that [`maskable`] leaves out (its separators not
/// counted): what a masked copy could still show.
#[must_use]
pub fn unmaskable(secret: &[u8]) -> usize {
    secret
        .split(|b| !maskable_byte(*b))
        .filter(|run| run.len() < MIN_PART)
        .map(<[u8]>::len)
        .sum()
}

/// The shortest part: the literal masker's `MIN_LEN`.
pub const MIN_PART: usize = crate::redact::literal::MIN_LEN;
/// The longest part: below the literal masker's `MAX_LEN`, so a piece
/// grown to take a short tail still fits.
pub const MAX_PART: usize = crate::redact::literal::MAX_LEN - MIN_PART;

const fn maskable_byte(b: u8) -> bool {
    matches!(b, 0x21..=0x7e) && !matches!(b, b'"' | b'\\')
}

/// What accepts a token: every condition given holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Oracle {
    /// The status is one of these (none: any).
    pub statuses: Vec<u16>,
    /// The status class (`2` for 2xx) is this one.
    pub class: Option<u16>,
    /// The body (decoded) holds these bytes.
    pub body: Option<Vec<u8>>,
    /// A header of this name (any case) is there and, when given, its
    /// value holds these bytes.
    pub header: Option<(String, Option<Vec<u8>>)>,
}

impl Oracle {
    /// Whether no condition is given.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.statuses.is_empty()
            && self.class.is_none()
            && self.body.is_none()
            && self.header.is_none()
    }

    /// Whether an answer of `status`, `headers` and `body` accepted the
    /// token. An oracle with no condition accepts nothing.
    #[must_use]
    pub fn accepts(&self, status: Option<u16>, headers: &Headers, body: &[u8]) -> bool {
        if self.is_empty() {
            return false;
        }
        if !self.statuses.is_empty() && !status.is_some_and(|s| self.statuses.contains(&s)) {
            return false;
        }
        if let Some(class) = self.class
            && status.is_none_or(|s| s / 100 != class)
        {
            return false;
        }
        if let Some(needle) = &self.body
            && memchr::memmem::find(body, needle).is_none()
        {
            return false;
        }
        if let Some((name, value)) = &self.header {
            let found = headers.iter().any(|h| {
                h.name().eq_ignore_ascii_case(name.as_bytes())
                    && value
                        .as_ref()
                        .is_none_or(|v| memchr::memmem::find(h.value(), v).is_some())
            });
            if !found {
                return false;
            }
        }
        true
    }

    /// The oracle in words, for the preview: `status 200, body holds 14
    /// bytes`.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.statuses.is_empty() {
            let list: Vec<String> = self.statuses.iter().map(u16::to_string).collect();
            parts.push(format!("status {}", list.join(" or ")));
        }
        if let Some(class) = self.class {
            parts.push(format!("status {class}xx (the reference answer's class)"));
        }
        if let Some(body) = &self.body {
            parts.push(format!("the body holds the {}-byte text given", body.len()));
        }
        if let Some((name, value)) = &self.header {
            parts.push(value.as_ref().map_or_else(
                || format!("header {name} is there"),
                |v| format!("header {name} holds the {}-byte text given", v.len()),
            ));
        }
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests;
