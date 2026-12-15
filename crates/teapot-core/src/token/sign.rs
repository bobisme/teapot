//! Editing a token's header and claims, signing it with a supplied key, and
//! the HMAC check `crack` reuses ([`hmac_matches`]).
//!
//! Owner: bn-2znx (notes/m6-5-layout.md). Pure functions over hostile
//! input; the keys are the caller's.
//!
//! # Editing
//!
//! [`make`] reads the header and the claims into ordered trees
//! ([`json::Node`]), applies each [`Change`] in order, and writes back only
//! a part that changed: an untouched header or claims segment is kept byte
//! for byte, and an untouched value inside a changed one keeps its text.
//! A duplicate key anywhere, nesting past [`json::MAX_DEPTH`], more than
//! [`MAX_CHANGES`] changes, more than [`MAX_SEGMENT`] bytes of new values
//! (charged as each is read) or a part that would pass [`MAX_SEGMENT`]
//! bytes is refused, and so is a header, given or edited, that uses a JWS
//! extension ([`super::unsupported_header`]). Without a key the token
//! keeps its old signature, which no longer matches when a part's bytes
//! changed: it is unsigned and unverified.
//!
//! # Signing
//!
//! With a [`Key`], [`make`] sets the header's `alg` to the key's algorithm
//! and signs `header.payload` with ring. A change to `alg` that disagrees
//! is refused, so `alg` is never what the caller did not ask for.
//!
//! | `alg` | Key |
//! |---|---|
//! | `HS256`, `HS384`, `HS512` | the secret's bytes, as given; never key material: PEM, OpenSSH, a JWK or DER ([`looks_like_key_material`]) |
//! | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` | an RSA private key, 2048 to 4096 bits (ring's range), PEM: PKCS#8 (`PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`) |
//! | `ES256`, `ES384` | a P-256 or P-384 private key, PEM PKCS#8 (`PRIVATE KEY`) |
//!
//! The key must fit the algorithm: an HMAC secret is never read as an RSA
//! or EC key, and no key, public or private, in any encoding
//! [`looks_like_key_material`] knows is used as an HMAC secret (that is
//! the key-confusion forgery, which is not this module's). `none` is refused:
//! a token without a signature is not signed. `ES512`, `ES256K` and
//! `EdDSA` are refused: ring cannot sign them, or they are outside this
//! workbench.
//!
//! A signature made here proves only that the token was signed with the
//! key given. It says nothing about what a server accepts.
//!
//! # A key is a secret
//!
//! No error holds a byte of a key, a token or a value, nor a whole PEM
//! banner (the record redactor would mask the rest of the message from
//! one). PEM and DER bytes are zeroed when dropped.

pub mod json;

use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, RsaKeyPair};
use thiserror::Error;
use zeroize::Zeroizing;

use self::json::{JsonError, Node, PathError};
use super::{MAX_SEGMENT, MAX_TOKEN_TEXT, Part, TokenError};
use crate::codec_text::b64;
use crate::codec_text::jwt::Jwt;

/// Most changes in one call.
pub const MAX_CHANGES: usize = 64;
/// Longest key text read: 64 KiB.
pub const MAX_KEY_TEXT: usize = 64 * 1024;

/// A JWS algorithm this module signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// HMAC SHA-256.
    Hs256,
    /// HMAC SHA-384.
    Hs384,
    /// HMAC SHA-512.
    Hs512,
    /// RSASSA-PKCS1-v1_5 SHA-256.
    Rs256,
    /// RSASSA-PKCS1-v1_5 SHA-384.
    Rs384,
    /// RSASSA-PKCS1-v1_5 SHA-512.
    Rs512,
    /// RSASSA-PSS SHA-256.
    Ps256,
    /// RSASSA-PSS SHA-384.
    Ps384,
    /// RSASSA-PSS SHA-512.
    Ps512,
    /// ECDSA P-256 SHA-256.
    Es256,
    /// ECDSA P-384 SHA-384.
    Es384,
}

/// The kind of key an algorithm takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// A shared secret.
    Hmac,
    /// An RSA private key.
    Rsa,
    /// An EC private key.
    Ecdsa,
}

impl Alg {
    /// Every algorithm signed here, in order.
    pub const ALL: [Self; 11] = [
        Self::Hs256,
        Self::Hs384,
        Self::Hs512,
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::Es256,
        Self::Es384,
    ];

    /// The JWS name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    /// The kind of key it takes.
    #[must_use]
    pub const fn family(self) -> Family {
        match self {
            Self::Hs256 | Self::Hs384 | Self::Hs512 => Family::Hmac,
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                Family::Rsa
            }
            Self::Es256 | Self::Es384 => Family::Ecdsa,
        }
    }

    /// The key it takes, in words.
    #[must_use]
    pub const fn wants(self) -> &'static str {
        match self {
            Self::Hs256 | Self::Hs384 | Self::Hs512 => "an HMAC secret (its text)",
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                "an RSA private key in PEM, PKCS#8 (BEGIN PRIVATE KEY) or PKCS#1 (BEGIN RSA PRIVATE KEY)"
            }
            Self::Es256 => "a P-256 EC private key in PEM PKCS#8 (BEGIN PRIVATE KEY)",
            Self::Es384 => "a P-384 EC private key in PEM PKCS#8 (BEGIN PRIVATE KEY)",
        }
    }

    /// The algorithm named `name` exactly (`HS256`, ...).
    ///
    /// # Errors
    ///
    /// [`AlgError`]: `none`, a JWS name signed nowhere here, or any other
    /// text (never repeated in the error: a header is the wire's).
    pub fn parse(name: &str) -> Result<Self, AlgError> {
        if let Some(alg) = Self::ALL.iter().find(|a| a.name() == name) {
            return Ok(*alg);
        }
        Err(match name {
            "none" => AlgError::None,
            "ES512" | "ES256K" | "EdDSA" => AlgError::Unsupported {
                name: match name {
                    "ES512" => "ES512",
                    "ES256K" => "ES256K",
                    _ => "EdDSA",
                },
            },
            _ => AlgError::Unknown,
        })
    }
}

/// Why no algorithm can be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AlgError {
    /// `none`.
    #[error(
        "`none` is not a signing algorithm: a token with alg none has no signature, so it is not signed"
    )]
    None,
    /// A JWS name this module does not sign.
    #[error(
        "{name} is not signed here: the signing algorithms are HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256 and ES384"
    )]
    Unsupported {
        /// The name.
        name: &'static str,
    },
    /// Any other text.
    #[error(
        "not a JWS algorithm name: the signing algorithms are HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256 and ES384"
    )]
    Unknown,
    /// No `--alg` and the header has no string `alg`.
    #[error("the header has no alg to sign with; say which with --alg")]
    Missing,
    /// A change to the header's `alg` that is not the signing algorithm.
    #[error(
        "a change to the header's alg disagrees with the signing algorithm {alg}; leave alg to the signing, and give --alg to sign with another"
    )]
    Conflict {
        /// The algorithm signed with.
        alg: &'static str,
    },
}

/// Why a key cannot sign. Never holds a byte of it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyError {
    /// Nothing given.
    #[error("the key is empty")]
    Empty,
    /// Longer than [`MAX_KEY_TEXT`].
    #[error("the key is longer than the limit of {MAX_KEY_TEXT} bytes")]
    TooLarge,
    /// Key material given for an HMAC algorithm: PEM, an OpenSSH key, a
    /// JSON Web Key or DER ([`looks_like_key_material`]).
    #[error(
        "{alg} signs with an HMAC secret, and this text is a key (PEM, OpenSSH, a JSON Web Key or DER): an RSA or EC key is never used as an HMAC secret (that is the key-confusion forgery, not a signature)"
    )]
    KeyForHmac {
        /// The algorithm.
        alg: &'static str,
    },
    /// Not PEM, for an RSA or EC algorithm.
    #[error("{alg} signs with {wants}; this key is not PEM, and an HMAC secret never signs {alg}", wants = .alg.wants(), alg = .alg.name())]
    NotPem {
        /// The algorithm.
        alg: Alg,
    },
    /// PEM that does not read.
    #[error("the key is not PEM this reads: {reason}")]
    BadPem {
        /// What is wrong (fixed text).
        reason: &'static str,
    },
    /// More than one PEM block.
    #[error("the key holds {count} PEM blocks; give one private key alone")]
    Blocks {
        /// How many.
        count: usize,
    },
    /// A public key or a certificate.
    #[error("the key is a public key or a certificate, which cannot sign; {alg} signs with {wants}", wants = .alg.wants(), alg = .alg.name())]
    Public {
        /// The algorithm.
        alg: Alg,
    },
    /// An encrypted private key.
    #[error(
        "the key is encrypted; give it decrypted (openssl pkey -in key.pem -out plain.pem), and keep the plain file private"
    )]
    Encrypted,
    /// A SEC1 EC key (`EC PRIVATE KEY`).
    #[error(
        "the key is a SEC1 EC key (BEGIN EC PRIVATE KEY); give it as PKCS#8: openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem"
    )]
    Sec1,
    /// A private key of the other family (an RSA key for ES256, an EC key
    /// for RS256).
    #[error("the key does not fit {alg}: {alg} signs with {wants}", wants = .alg.wants(), alg = .alg.name())]
    Mismatch {
        /// The algorithm.
        alg: Alg,
    },
    /// A PEM block that is not a key.
    #[error("the PEM block is not a private key; {alg} signs with {wants}", wants = .alg.wants(), alg = .alg.name())]
    NotAKey {
        /// The algorithm.
        alg: Alg,
    },
    /// ring refused the key.
    #[error("the key does not read as {wants} (ring: {why})", wants = .alg.wants())]
    Rejected {
        /// The algorithm.
        alg: Alg,
        /// ring's reason, one of its fixed words.
        why: &'static str,
    },
}

impl KeyError {
    /// Whether the key is of the wrong kind for the algorithm, rather than
    /// a key that does not read.
    #[must_use]
    pub fn is_mismatch(&self) -> bool {
        match self {
            Self::KeyForHmac { .. }
            | Self::NotPem { .. }
            | Self::Public { .. }
            | Self::Mismatch { .. } => true,
            Self::Rejected { why, .. } => *why == "WrongAlgorithm",
            _ => false,
        }
    }
}

/// Which object a change edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The header.
    Header,
    /// The claims (the payload).
    Claims,
}

impl Target {
    /// `header` or `claims`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Claims => "claims",
        }
    }
}

/// One change to a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change<'a> {
    /// Put a JSON value at a path.
    Set {
        /// The object.
        target: Target,
        /// The JSON Pointer.
        path: &'a str,
        /// The value, JSON text.
        value: &'a str,
    },
    /// Remove the member at a path.
    Unset {
        /// The object.
        target: Target,
        /// The JSON Pointer.
        path: &'a str,
    },
}

impl<'a> Change<'a> {
    /// A set from `PATH=JSON` (split at the first `=`).
    ///
    /// # Errors
    ///
    /// [`EditError::NoValue`] without an `=`.
    pub fn set(target: Target, text: &'a str, number: usize) -> Result<Self, EditError> {
        let (path, value) = text.split_once('=').ok_or(EditError::NoValue { number })?;
        Ok(Self::Set {
            target,
            path,
            value,
        })
    }

    /// The object it edits.
    #[must_use]
    pub const fn target(&self) -> Target {
        match self {
            Self::Set { target, .. } | Self::Unset { target, .. } => *target,
        }
    }

    /// The JSON Pointer.
    #[must_use]
    pub const fn path(&self) -> &'a str {
        match self {
            Self::Set { path, .. } | Self::Unset { path, .. } => path,
        }
    }

    /// `set` or `unset`.
    #[must_use]
    pub const fn op(&self) -> &'static str {
        match self {
            Self::Set { .. } => "set",
            Self::Unset { .. } => "unset",
        }
    }
}

/// Why a change cannot be made. `number` counts the changes from 1, in the
/// order they are applied; no variant holds a key or a value of the token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EditError {
    /// More than [`MAX_CHANGES`].
    #[error("{count} changes, more than the limit of {MAX_CHANGES}")]
    TooMany {
        /// How many.
        count: usize,
    },
    /// A set without `=`.
    #[error("change {number} has no =: a set is PATH=JSON, such as /role=\"admin\"")]
    NoValue {
        /// The change.
        number: usize,
    },
    /// The path cannot be used.
    #[error("change {number}, {target} {path}: {error}", target = .target.name())]
    Path {
        /// The change.
        number: usize,
        /// The object.
        target: Target,
        /// The caller's path, as printable ASCII.
        path: String,
        /// What is wrong.
        error: PathError,
    },
    /// The value is not JSON.
    #[error(
        "change {number}: the value {error}; a set is PATH=JSON, so a string is quoted: /role=\"admin\""
    )]
    Value {
        /// The change.
        number: usize,
        /// What is wrong.
        error: JsonError,
    },
    /// The new values together pass [`MAX_SEGMENT`] bytes.
    #[error("the new values are more than {MAX_SEGMENT} bytes together")]
    ValuesTooLarge,
}

/// Why a token cannot be made.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MakeError {
    /// The input is not a token this workbench decodes.
    #[error("{0}")]
    Token(#[from] TokenError),
    /// The input's header or claims cannot be edited.
    #[error("the token's {} {error}", .part.name())]
    Json {
        /// Which part.
        part: Part,
        /// What is wrong.
        error: JsonError,
    },
    /// A change.
    #[error("{0}")]
    Edit(#[from] EditError),
    /// The algorithm.
    #[error("{0}")]
    Alg(#[from] AlgError),
    /// The token's own `alg`, signing without a chosen algorithm.
    #[error("the token's alg: {0}")]
    HeaderAlg(AlgError),
    /// The key.
    #[error("{0}")]
    Key(#[from] KeyError),
    /// A part, or the whole token, would pass its cap.
    #[error("the {what} would be more than {max} bytes")]
    TooLarge {
        /// `header`, `claims` or `token`.
        what: &'static str,
        /// The cap.
        max: usize,
    },
    /// The token, or the edited header, uses a JWS extension
    /// ([`super::unsupported_header`]).
    #[error("{}", super::UNSUPPORTED_HEADER)]
    UnsupportedHeader,
    /// ring could not sign.
    #[error("the signature could not be made")]
    Signing,
}

/// A key ready to sign, for one algorithm. `Debug` shows no key material.
pub struct Key {
    alg: Alg,
    inner: Inner,
}

enum Inner {
    Hmac(hmac::Key),
    Rsa(Box<RsaKeyPair>),
    Ecdsa(EcdsaKeyPair),
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({}, <redacted>)", self.alg.name())
    }
}

/// The labels of a PEM block's lines.
const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";

/// One PEM block: its label and its bytes. Strict: white space around it,
/// one `BEGIN`, base64 lines, the matching `END`; no headers.
fn pem(text: &str) -> Result<(&str, Zeroizing<Vec<u8>>), KeyError> {
    use base64::Engine as _;

    let text = text.trim();
    let count = text.matches(BEGIN).count();
    if count > 1 {
        return Err(KeyError::Blocks { count });
    }
    let rest = text.strip_prefix(BEGIN).ok_or(KeyError::BadPem {
        reason: "it does not start with a BEGIN line",
    })?;
    let (label, rest) = rest.split_once(DASHES).ok_or(KeyError::BadPem {
        reason: "the BEGIN line does not end with five dashes",
    })?;
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b' ' || b.is_ascii_digit())
    {
        return Err(KeyError::BadPem {
            reason: "the BEGIN line has no label of capitals",
        });
    }
    let end = format!("{END}{label}{DASHES}");
    let body = rest.strip_suffix(end.as_str()).ok_or(KeyError::BadPem {
        reason: "it does not end with the END line of its label",
    })?;
    if body.contains(':') {
        // `Proc-Type: 4,ENCRYPTED` and other RFC 1421 headers.
        return Err(if body.contains("ENCRYPTED") {
            KeyError::Encrypted
        } else {
            KeyError::BadPem {
                reason: "it has header lines",
            }
        });
    }
    let mut b64 = Zeroizing::new(String::with_capacity(body.len()));
    for c in body.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') {
            b64.push(c);
        } else if !c.is_ascii_whitespace() {
            return Err(KeyError::BadPem {
                reason: "the body is not base64",
            });
        }
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| KeyError::BadPem {
            reason: "the body is not base64",
        })?;
    Ok((label, Zeroizing::new(bytes)))
}

/// The OpenSSH key types a line of key text starts with: `ssh-rsa`,
/// `ssh-ed25519`, `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com`,
/// `sk-ecdsa-sha2-nistp256@openssh.com` and their certificates.
const OPENSSH_TYPES: [&str; 4] = ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"];

/// The first lines of the other SSH key files: RFC 4716 (`ssh-keygen -e`)
/// and `PuTTY`'s.
const SSH_FILES: [&str; 2] = ["---- BEGIN SSH2 ", "PuTTY-User-Key-File-"];

/// Whether `bytes`, given as an HMAC secret, is a key instead.
///
/// An RSA or EC key (public or private) must never be an HMAC secret,
/// which is the key-confusion forgery. After a UTF-8 byte order mark is
/// dropped, true when any of these holds:
///
/// - the text holds `-----BEGIN` anywhere (PEM, after a preamble or not);
/// - a line, trimmed, starts with an OpenSSH key type ([`OPENSSH_TYPES`])
///   or opens an RFC 4716 or `PuTTY` key file ([`SSH_FILES`]);
/// - the text holds a `{` and, anywhere, `kty` in any ASCII case or a
///   JSON `\u` escape ([`looks_like_jwk`]): a textual rule, not a parse,
///   so a JWK or a JWKS is caught wherever its brace sits;
/// - the bytes, or the trimmed text, are one DER `SEQUENCE` exactly or an
///   SSH public key blob ([`is_binary_key`]), or UTF-8 text the JWK rule
///   refuses, raw or after a strict base64 or base64url decode: of the whole text with white space removed, of
///   each run of lines that are base64 alone, or of each word of the other
///   lines (SPKI, PKCS#1, PKCS#8, SEC1 and certificates are each one
///   `SEQUENCE`).
///
/// The DER check reads only the outer tag and length; each line, word and
/// run is decoded once. A real HMAC secret that is exactly one DER
/// `SEQUENCE` is not a realistic case.
#[must_use]
pub fn looks_like_key_material(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.windows(10).any(|w| w == b"-----BEGIN") {
        return true;
    }
    if bytes.split(|&b| b == b'\n').any(|line| {
        let line = line.trim_ascii();
        OPENSSH_TYPES
            .iter()
            .chain(&SSH_FILES)
            .any(|t| line.starts_with(t.as_bytes()))
    }) {
        return true;
    }
    if looks_like_jwk(bytes) {
        return true;
    }
    let trimmed = bytes.trim_ascii();
    is_binary_key(bytes) || is_binary_key(trimmed) || base64_key(trimmed) || base64_lines(bytes)
}

/// Whether `bytes` could be read as a JSON Web Key: it holds a `{` and,
/// anywhere, `kty` in any ASCII case or a JSON `\u` escape (which could
/// spell `kty` or a quote). Every JWK carries `kty`, so no JSON is parsed:
/// one pass over the bytes, wherever the brace is.
fn looks_like_jwk(bytes: &[u8]) -> bool {
    bytes.contains(&b'{')
        && (bytes.windows(3).any(|w| w.eq_ignore_ascii_case(b"kty"))
            || bytes.windows(2).any(|w| w == b"\\u"))
}

/// Whether a run of lines that are base64 alone, or a word of another
/// line, decodes to a key ([`base64_key`]).
fn base64_lines(bytes: &[u8]) -> bool {
    let base64_char =
        |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=');
    let mut run: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    for line in bytes.split(|&b| b == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line.iter().all(base64_char) {
            run.extend_from_slice(line);
            continue;
        }
        if base64_key(&run) {
            return true;
        }
        run.clear();
        if line
            .split(u8::is_ascii_whitespace)
            .any(|word| !word.is_empty() && base64_key(word))
        {
            return true;
        }
    }
    base64_key(&run)
}

/// Whether `bytes` is one DER `SEQUENCE` whose length covers it exactly,
/// or an SSH public key blob.
fn is_binary_key(bytes: &[u8]) -> bool {
    is_der_sequence(bytes) || is_ssh_blob(bytes)
}

/// Whether `bytes` is one DER `SEQUENCE` whose length covers it exactly.
/// Reads the tag and the length only: short form, or long form of 1 to 4
/// bytes.
fn is_der_sequence(bytes: &[u8]) -> bool {
    let [0x30, first, rest @ ..] = bytes else {
        return false;
    };
    let (len, body) = if *first < 0x80 {
        (usize::from(*first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if !(1..=4).contains(&count) || rest.len() < count {
            return false;
        }
        let (len, body) = rest.split_at(count);
        (
            len.iter().fold(0_usize, |n, &b| (n << 8) | usize::from(b)),
            body,
        )
    };
    len == body.len()
}

/// Whether `bytes` starts as an SSH public key blob (RFC 4253): a 4-byte
/// big-endian length, then an OpenSSH key type of that length.
fn is_ssh_blob(bytes: &[u8]) -> bool {
    let [a, b, c, d, rest @ ..] = bytes else {
        return false;
    };
    let len = u32::from_be_bytes([*a, *b, *c, *d]);
    usize::try_from(len).is_ok_and(|len| {
        (1..=64).contains(&len)
            && rest
                .get(..len)
                .is_some_and(|name| OPENSSH_TYPES.iter().any(|t| name.starts_with(t.as_bytes())))
    })
}

/// Whether `text`, white space removed, decodes strictly as base64 or
/// base64url (padded or not) to one DER `SEQUENCE`, an SSH blob, or UTF-8
/// text the JWK rule ([`looks_like_jwk`]) refuses.
fn base64_key(text: &[u8]) -> bool {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

    let packed: Zeroizing<Vec<u8>> = Zeroizing::new(
        text.iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect(),
    );
    if packed.is_empty() {
        return false;
    }
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .any(|engine| {
            engine.decode(&*packed).is_ok_and(|bytes| {
                let bytes = Zeroizing::new(bytes);
                is_binary_key(&bytes)
                    || (std::str::from_utf8(&bytes).is_ok() && looks_like_jwk(&bytes))
            })
        })
}

/// ring's reason for refusing a key, as one of its fixed words.
fn ring_reason(e: &ring::error::KeyRejected) -> &'static str {
    const WORDS: &[&str] = &[
        "InconsistentComponents",
        "InvalidComponent",
        "InvalidEncoding",
        "PublicKeyIsMissing",
        "TooSmall",
        "TooLarge",
        "VersionNotSupported",
        "WrongAlgorithm",
        "PrivateModulusLenNotMultipleOf512Bits",
        "UnexpectedError",
    ];
    let said = e.to_string();
    WORDS
        .iter()
        .find(|w| **w == said)
        .copied()
        .unwrap_or("UnexpectedError")
}

impl Key {
    /// Reads `text` as a key for `alg`, and nothing else: no other form of
    /// key is tried.
    ///
    /// # Errors
    ///
    /// [`KeyError`], which never holds a byte of `text`.
    pub fn new(alg: Alg, text: &str) -> Result<Self, KeyError> {
        if text.len() > MAX_KEY_TEXT {
            return Err(KeyError::TooLarge);
        }
        if text.is_empty() {
            return Err(KeyError::Empty);
        }
        let inner = match alg.family() {
            Family::Hmac => {
                if looks_like_key_material(text.as_bytes()) {
                    return Err(KeyError::KeyForHmac { alg: alg.name() });
                }
                let algorithm = match alg {
                    Alg::Hs256 => hmac::HMAC_SHA256,
                    Alg::Hs384 => hmac::HMAC_SHA384,
                    _ => hmac::HMAC_SHA512,
                };
                Inner::Hmac(hmac::Key::new(algorithm, text.as_bytes()))
            }
            Family::Rsa | Family::Ecdsa => {
                if !text.trim_start().starts_with(BEGIN) {
                    return Err(KeyError::NotPem { alg });
                }
                let (label, der) = pem(text)?;
                Self::pem_key(alg, label, &der)?
            }
        };
        Ok(Self { alg, inner })
    }

    fn pem_key(alg: Alg, label: &str, der: &[u8]) -> Result<Inner, KeyError> {
        let rejected = |e: ring::error::KeyRejected| KeyError::Rejected {
            alg,
            why: ring_reason(&e),
        };
        match (label, alg.family()) {
            ("PUBLIC KEY" | "RSA PUBLIC KEY" | "EC PUBLIC KEY" | "CERTIFICATE", _) => {
                Err(KeyError::Public { alg })
            }
            ("ENCRYPTED PRIVATE KEY", _) => Err(KeyError::Encrypted),
            ("EC PRIVATE KEY", Family::Ecdsa) => Err(KeyError::Sec1),
            ("EC PRIVATE KEY", _) | ("RSA PRIVATE KEY", Family::Ecdsa) => {
                Err(KeyError::Mismatch { alg })
            }
            ("RSA PRIVATE KEY", _) => RsaKeyPair::from_der(der)
                .map(|k| Inner::Rsa(Box::new(k)))
                .map_err(rejected),
            ("PRIVATE KEY", Family::Rsa) => RsaKeyPair::from_pkcs8(der)
                .map(|k| Inner::Rsa(Box::new(k)))
                .map_err(rejected),
            ("PRIVATE KEY", _) => {
                let algorithm = match alg {
                    Alg::Es256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    _ => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                };
                EcdsaKeyPair::from_pkcs8(algorithm, der, &SystemRandom::new())
                    .map(Inner::Ecdsa)
                    .map_err(rejected)
            }
            _ => Err(KeyError::NotAKey { alg }),
        }
    }

    /// The algorithm it signs with.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        self.alg
    }

    /// The key in words, with no key material: `an HMAC secret of 32
    /// bytes`, `an RSA key of 2048 bits`, `a P-256 EC key`.
    #[must_use]
    pub fn describe(&self, secret_len: usize) -> String {
        match &self.inner {
            Inner::Hmac(_) => format!("an HMAC secret of {secret_len} bytes"),
            Inner::Rsa(k) => format!("an RSA key of {} bits", k.public().modulus_len() * 8),
            Inner::Ecdsa(_) => match self.alg {
                Alg::Es256 => "a P-256 EC key".to_owned(),
                _ => "a P-384 EC key".to_owned(),
            },
        }
    }

    /// bn-1hvi: the public half of an RSA or EC key as a JWK (RFC 7517:
    /// `kty`, `n` and `e`, or `kty`, `crv`, `x` and `y`), the value `token
    /// attack` puts in a `jwk` header. `None` for an HMAC secret, which has
    /// no public half.
    #[must_use]
    pub fn public_jwk(&self) -> Option<serde_json::Value> {
        use ring::signature::KeyPair as _;

        let e64 = |bytes: &[u8]| b64::encode(bytes, true, MAX_TOKEN_TEXT).ok();
        match &self.inner {
            Inner::Hmac(_) => None,
            Inner::Rsa(key) => {
                let parts: signature::RsaPublicKeyComponents<Vec<u8>> = key.public().into();
                Some(serde_json::json!({
                    "kty": "RSA",
                    "n": e64(&parts.n)?,
                    "e": e64(&parts.e)?,
                }))
            }
            Inner::Ecdsa(key) => {
                // An uncompressed point: 0x04, then x and y of equal size.
                let point = key.public_key().as_ref();
                let (tag, xy) = point.split_first()?;
                if *tag != 4 || xy.len() % 2 != 0 {
                    return None;
                }
                let (x, y) = xy.split_at(xy.len() / 2);
                let crv = if self.alg == Alg::Es256 {
                    "P-256"
                } else {
                    "P-384"
                };
                Some(serde_json::json!({
                    "kty": "EC",
                    "crv": crv,
                    "x": e64(x)?,
                    "y": e64(y)?,
                }))
            }
        }
    }

    /// Signs `input`.
    ///
    /// # Errors
    ///
    /// [`MakeError::Signing`] when ring fails (no randomness).
    pub fn sign(&self, input: &[u8]) -> Result<Vec<u8>, MakeError> {
        let rng = SystemRandom::new();
        match &self.inner {
            Inner::Hmac(key) => Ok(hmac::sign(key, input).as_ref().to_vec()),
            Inner::Rsa(key) => {
                let padding: &'static dyn signature::RsaEncoding = match self.alg {
                    Alg::Rs256 => &signature::RSA_PKCS1_SHA256,
                    Alg::Rs384 => &signature::RSA_PKCS1_SHA384,
                    Alg::Rs512 => &signature::RSA_PKCS1_SHA512,
                    Alg::Ps256 => &signature::RSA_PSS_SHA256,
                    Alg::Ps384 => &signature::RSA_PSS_SHA384,
                    _ => &signature::RSA_PSS_SHA512,
                };
                let mut out = vec![0; key.public().modulus_len()];
                key.sign(padding, &rng, input, &mut out)
                    .map_err(|_| MakeError::Signing)?;
                Ok(out)
            }
            Inner::Ecdsa(key) => key
                .sign(&rng, input)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| MakeError::Signing),
        }
    }
}

/// Whether `signature` is the HMAC of `input` under `secret` for `alg`
/// (an `HS*` algorithm; any other is false). Constant time. The check
/// `token crack` (bn-1r3d) runs for each candidate secret.
#[must_use]
pub fn hmac_matches(alg: Alg, secret: &[u8], input: &[u8], signature: &[u8]) -> bool {
    let algorithm = match alg {
        Alg::Hs256 => hmac::HMAC_SHA256,
        Alg::Hs384 => hmac::HMAC_SHA384,
        Alg::Hs512 => hmac::HMAC_SHA512,
        _ => return false,
    };
    hmac::verify(&hmac::Key::new(algorithm, secret), input, signature).is_ok()
}

/// A token made by [`make`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The new token's text: a credential, never logged.
    pub text: String,
    /// It, decoded.
    pub token: Jwt,
    /// The algorithm it was signed with; `None`: not signed, it carries the
    /// old signature.
    pub signed: Option<Alg>,
    /// Whether the header segment's bytes differ from the input's.
    pub header_changed: bool,
    /// Whether the claims segment's bytes differ from the input's.
    pub claims_changed: bool,
    /// Whether signing set `alg` in the header (it was another value).
    pub alg_set: bool,
    /// Signed: the key, in words with no key material ([`Key::describe`]).
    pub key: Option<String>,
}

/// How [`make`] signs: the algorithm (`None`: the token's own `alg`, read
/// after the strict parse) and the key's text.
#[derive(Clone, Copy)]
pub struct Signing<'a> {
    /// The algorithm chosen, if any.
    pub alg: Option<Alg>,
    /// The key's text: a secret, never logged.
    pub key: &'a str,
}

impl std::fmt::Debug for Signing<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signing({:?}, <redacted>)", self.alg)
    }
}

/// The algorithm a header's `alg` names, as the strict parse read it.
fn header_alg(alg: Option<&Node>) -> Result<Alg, MakeError> {
    let Some(node) = alg else {
        return Err(AlgError::Missing.into());
    };
    let name = match node {
        Node::Scalar(raw) => serde_json::from_str::<String>(raw).ok(),
        _ => None,
    };
    let name = name.ok_or(MakeError::HeaderAlg(AlgError::Unknown))?;
    Alg::parse(&name).map_err(MakeError::HeaderAlg)
}

/// [`super::decode`], with the JSON refusals as [`MakeError::Json`]: the one
/// error for a part [`json`] refuses, whichever read finds it.
fn decoded(text: &str) -> Result<crate::codec_text::jwt::Jwt, MakeError> {
    super::decode(text).map_err(|e| match e {
        TokenError::Json { part, error } => MakeError::Json { part, error },
        e => MakeError::Token(e),
    })
}

/// A part read for editing: its segment text, its tree, whether it changed.
struct Editable<'a> {
    segment: &'a str,
    tree: Node,
    changed: bool,
}

impl<'a> Editable<'a> {
    fn read(part: Part, segment: &'a str) -> Result<Self, MakeError> {
        let bytes = super::segment(part, segment)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| MakeError::Json {
            part,
            error: JsonError::NotJson,
        })?;
        let tree = json::parse(text, 0).map_err(|error| MakeError::Json { part, error })?;
        if !matches!(tree, Node::Object(_)) {
            return Err(TokenError::NotObject { part }.into());
        }
        Ok(Self {
            segment,
            tree,
            changed: false,
        })
    }

    /// The segment: as it was when unchanged, else written within
    /// [`MAX_SEGMENT`] bytes and encoded.
    fn segment(&self, what: &'static str) -> Result<String, MakeError> {
        if !self.changed {
            return Ok(self.segment.to_owned());
        }
        let too_large = MakeError::TooLarge {
            what,
            max: MAX_SEGMENT,
        };
        let mut out = String::new();
        self.tree
            .write(&mut out, MAX_SEGMENT)
            .map_err(|_| too_large.clone())?;
        b64::encode(out.as_bytes(), true, MAX_TOKEN_TEXT).map_err(|_| too_large)
    }
}

/// A printable form of a caller's path for an error: printable ASCII, at
/// most 64 bytes.
fn shown_path(path: &str) -> String {
    crate::codec_text::jwt::tidy(path.as_bytes())
}

/// Applies `changes` in order; whether one of them named the header's
/// `alg`. New values are charged against [`MAX_SEGMENT`] before each is
/// read.
fn apply<'a>(
    header: &mut Editable<'a>,
    claims: &mut Editable<'a>,
    changes: &[Change<'_>],
) -> Result<bool, MakeError> {
    let mut value_bytes = 0_usize;
    let mut alg_touched = false;
    for (i, change) in changes.iter().enumerate() {
        let number = i + 1;
        let path_error = |error: PathError| EditError::Path {
            number,
            target: change.target(),
            path: shown_path(change.path()),
            error,
        };
        let steps = json::path(change.path()).map_err(path_error)?;
        let part = match change.target() {
            Target::Header => {
                alg_touched |= steps.len() == 1 && steps[0] == "alg";
                &mut *header
            }
            Target::Claims => &mut *claims,
        };
        match change {
            Change::Set { value, .. } => {
                value_bytes = value_bytes.saturating_add(value.len());
                if value_bytes > MAX_SEGMENT {
                    return Err(EditError::ValuesTooLarge.into());
                }
                let node = json::parse(value, steps.len())
                    .map_err(|error| EditError::Value { number, error })?;
                part.tree.set(&steps, node).map_err(path_error)?;
            }
            Change::Unset { .. } => part.tree.unset(&steps).map_err(path_error)?,
        }
        part.changed = true;
    }
    Ok(alg_touched)
}

/// Makes the header's `alg` the signing algorithm; whether it had to be
/// set. A change the caller made to `alg` that disagrees is refused.
fn set_alg(header: &mut Editable<'_>, alg: Alg, touched: bool) -> Result<bool, MakeError> {
    let name = alg.name();
    let quoted = format!("\"{name}\"");
    // The header's alg as JSON text; a spelling with escapes is not the
    // name, so it is set again.
    let now = header.tree.get("alg").and_then(|v| match v {
        Node::Scalar(s) => Some(s.as_str()),
        _ => None,
    });
    if now == Some(quoted.as_str()) {
        return Ok(false);
    }
    if touched {
        return Err(AlgError::Conflict { alg: name }.into());
    }
    header
        .tree
        .set(&["alg".to_owned()], Node::Scalar(quoted))
        .map_err(|_| MakeError::Signing)?;
    header.changed = true;
    Ok(true)
}

/// Edits the token `text` and, with `signing`, signs it.
///
/// The token is read strictly first (a duplicate key anywhere is refused),
/// then the changes apply in order. With `signing`, the algorithm is the
/// one chosen or the token's own `alg` as read before the changes, the key
/// must fit it ([`Key::new`]), the header's `alg` becomes it (a change to
/// `alg` that disagrees is refused) and the token is signed. Without, it
/// keeps its old signature segment, which no longer matches if anything
/// changed.
///
/// # Errors
///
/// [`MakeError`], which never holds a byte of the token, a value or the key.
pub fn make(
    text: &str,
    changes: &[Change<'_>],
    signing: Option<Signing<'_>>,
) -> Result<Made, MakeError> {
    if changes.len() > MAX_CHANGES {
        return Err(EditError::TooMany {
            count: changes.len(),
        }
        .into());
    }
    // Checks the token whole (size, segments, base64url, objects, and the
    // JSON of header and claims by `json`: a duplicate key is refused here,
    // before any value of the token is read).
    if super::unsupported_header(&decoded(text)?.header) {
        return Err(MakeError::UnsupportedHeader);
    }
    let mut segments = text.trim().split('.');
    let (Some(header), Some(claims), Some(signature)) =
        (segments.next(), segments.next(), segments.next())
    else {
        return Err(TokenError::Segments { found: 0 }.into());
    };
    let mut header = Editable::read(Part::Header, header)?;
    let mut claims = Editable::read(Part::Payload, claims)?;
    let key = match signing {
        Some(signing) => {
            let alg = match signing.alg {
                Some(alg) => alg,
                None => header_alg(header.tree.get("alg"))?,
            };
            Some(Key::new(alg, signing.key)?)
        }
        None => None,
    };
    let key = key.as_ref();

    let alg_touched = apply(&mut header, &mut claims, changes)?;
    let alg_set = match key {
        Some(key) => set_alg(&mut header, key.alg(), alg_touched)?,
        None => false,
    };

    let header_text = header.segment("header")?;
    let claims_text = claims.segment("claims")?;
    let input_len = header_text.len() + 1 + claims_text.len();
    let signature = match key {
        Some(key) => {
            if input_len > MAX_TOKEN_TEXT {
                return Err(MakeError::TooLarge {
                    what: "token",
                    max: MAX_TOKEN_TEXT,
                });
            }
            let input = format!("{header_text}.{claims_text}");
            let bytes = key.sign(input.as_bytes())?;
            b64::encode(&bytes, true, MAX_TOKEN_TEXT).map_err(|_| MakeError::TooLarge {
                what: "token",
                max: MAX_TOKEN_TEXT,
            })?
        }
        None => signature.to_owned(),
    };
    if input_len + 1 + signature.len() > MAX_TOKEN_TEXT {
        return Err(MakeError::TooLarge {
            what: "token",
            max: MAX_TOKEN_TEXT,
        });
    }
    let text = format!("{header_text}.{claims_text}.{signature}");
    let token = decoded(&text)?;
    if super::unsupported_header(&token.header) {
        return Err(MakeError::UnsupportedHeader);
    }
    Ok(Made {
        text,
        token,
        signed: key.map(Key::alg),
        // By bytes, not by whether a change ran: setting a value to the
        // one it had re-encodes to the same segment.
        header_changed: header_text != header.segment,
        claims_changed: claims_text != claims.segment,
        alg_set,
        key: key.map(|k| k.describe(signing.map_or(0, |s| s.key.len()))),
    })
}

#[cfg(test)]
mod tests;
