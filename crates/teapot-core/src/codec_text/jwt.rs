//! JWT: decode header and payload, show `alg` and expiry. Never verifies or signs
//! (the token workbench is 1.1).
//!
//! Owner: bn-3g0.
//!
//! A token is three base64url segments joined by dots; the first two decode to
//! JSON, the third is the signature, which is only measured, never checked.
//! Everything shown here comes from an unverified token: any party can write
//! any claim, so [`Jwt`] says nothing about whether the token is genuine.
//!
//! # One JSON reader
//!
//! The header and the claims are read by `token::sign::json`, the bounded
//! reader of `token decode`, `edit` and `sign`: [`read_parts`] is the one
//! read of a token's parts, and `token::decode` calls it too. A key twice
//! in any object, at any depth, or nesting past 32 levels, is refused
//! ([`Refusal`], [`CodecError::Refused`]): parsers disagree on which of two
//! keys wins, so no value of such a token is shown or used. No caller reads
//! a part last-wins (bn-1yzh).

use std::fmt;

use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{CodecError, Format, b64};
use crate::token::Part;
use crate::token::sign::json::{self, JsonError, Node};

const fn invalid(reason: &'static str) -> CodecError {
    CodecError::Invalid {
        format: Format::Jwt,
        reason,
    }
}

/// A decoded, unverified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwt {
    /// The header, a JSON object.
    pub header: Map<String, Value>,
    /// The payload (the claims), a JSON object.
    pub payload: Map<String, Value>,
    /// Size of the signature in bytes (0: none, as with `alg: none`).
    pub signature_len: usize,
}

impl Jwt {
    /// The `alg` header, if it is a string.
    #[must_use]
    pub fn alg(&self) -> Option<&str> {
        self.header.get("alg").and_then(Value::as_str)
    }

    /// The `typ` header, if it is a string.
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.header.get("typ").and_then(Value::as_str)
    }

    /// A numeric claim as whole seconds since the Unix epoch.
    #[must_use]
    pub fn seconds(&self, claim: &str) -> Option<i64> {
        let v = self.payload.get(claim)?;
        v.as_i64().or_else(|| {
            let f = v.as_f64()?;
            // Whole seconds are all a date needs; out-of-range floats are not dates.
            // The range check above the cast keeps it exact.
            #[allow(clippy::cast_possible_truncation)]
            (f.is_finite() && f.abs() < 1.0e15).then(|| f.floor() as i64)
        })
    }

    /// The `exp` claim.
    #[must_use]
    pub fn exp(&self) -> Option<i64> {
        self.seconds("exp")
    }

    /// A claim holding a time, as RFC 3339 UTC; `None` when absent or out of range.
    #[must_use]
    pub fn time(&self, claim: &str) -> Option<String> {
        OffsetDateTime::from_unix_timestamp(self.seconds(claim)?)
            .ok()?
            .format(&Rfc3339)
            .ok()
    }

    /// The token as compact JSON, `{"header": ..., "payload": ...}`.
    #[must_use]
    pub fn render(&self) -> String {
        let mut whole = Map::new();
        whole.insert("header".to_owned(), Value::Object(self.header.clone()));
        whole.insert("payload".to_owned(), Value::Object(self.payload.clone()));
        // A map of JSON values always serialises.
        serde_json::to_string(&Value::Object(whole)).unwrap_or_default()
    }
}

/// Whether `input` has the shape of a JWT: three dot-separated runs of base64url
/// characters, the first two non-empty. A cheap pre-check; [`parse`] decides.
#[must_use]
pub fn looks_like(input: &str) -> bool {
    let parts: Vec<&str> = input.trim().split('.').collect();
    parts.len() == 3
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts.iter().all(|p| {
            p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
}

/// One base64url segment, decoded; at most `max` bytes. Shared with the
/// token workbench (`crate::token`, bn-1645), so both agree on a segment.
pub(crate) fn segment(text: &str, max: usize) -> Result<Vec<u8>, CodecError> {
    let (bytes, alphabet) = b64::decode(text, max)?;
    if alphabet == b64::Alphabet::Standard {
        return Err(invalid("a segment uses the standard base64 alphabet"));
    }
    Ok(bytes)
}

/// A token whose header or claims the shared JSON reader refuses.
///
/// That is a key twice in an object, or nesting too deep. It holds no byte
/// of the token, and reads as `token decode` says it: `the token's payload
/// has a duplicate key in an object`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The part refused: the header or the payload.
    pub part: Part,
    /// What is wrong.
    pub error: JsonError,
}

impl Refusal {
    /// The stable kebab-case reason, the one `token decode` gives
    /// (`TokenError::kind`): `duplicate-key`, `too-deep` or `not-json`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self.error {
            JsonError::Duplicate => "duplicate-key",
            JsonError::TooDeep => "too-deep",
            JsonError::NotJson => "not-json",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the token's {} {}", self.part.name(), self.error)
    }
}

/// Why one part of a token is not read ([`read_parts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PartError {
    /// The segment is not base64url, or decodes past the bound.
    Segment(CodecError),
    /// The header or claims are not a JSON object (or not JSON at all).
    NotObject,
    /// A JSON object the shared reader refuses.
    Json(JsonError),
}

/// A decoded segment as a JSON object, read by the shared reader first: a
/// key twice anywhere, or nesting past its bound, is [`PartError::Json`].
/// Only bytes it accepted are built into the map, so no key is read
/// last-wins.
pub(crate) fn object(bytes: &[u8]) -> Result<Map<String, Value>, PartError> {
    let text = std::str::from_utf8(bytes).map_err(|_| PartError::NotObject)?;
    match json::parse(text, 0) {
        Ok(Node::Object(_)) => {}
        Ok(_) | Err(JsonError::NotJson) => return Err(PartError::NotObject),
        // The reader refuses a duplicate key or depth anywhere inside a
        // value whose syntax it has already checked whole. Only an object is
        // a header or claims: a list of objects with a key twice is not one.
        Err(error)
            if text
                .trim_start_matches([' ', '\t', '\n', '\r'])
                .starts_with('{') =>
        {
            return Err(PartError::Json(error));
        }
        Err(_) => return Err(PartError::NotObject),
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(PartError::NotObject),
    }
}

/// Reads the three segments of a signed token, each decoding to at most
/// `max` bytes: the one read of a header and claims (module doc, "One JSON
/// reader").
///
/// A JSON refusal is only said once the whole token is otherwise valid:
/// every segment decoded and both parts whole JSON objects. Anything that
/// fails earlier is not a token at all, and says what is wrong with it
/// (th-c0pee9). So a search never counts junk that happens to decode part
/// way as a token it could not read.
pub(crate) fn read_parts(
    header: &str,
    payload: &str,
    signature: &str,
    max: usize,
) -> Result<Jwt, (Part, PartError)> {
    let read = |text: &str| object(&segment(text, max).map_err(PartError::Segment)?);
    let mut refused = None;
    let mut keep = |part: Part, read: Result<Map<String, Value>, PartError>| match read {
        Ok(map) => Ok(map),
        Err(PartError::Json(error)) => {
            refused.get_or_insert((part, PartError::Json(error)));
            Ok(Map::new())
        }
        Err(e) => Err((part, e)),
    };
    let header = keep(Part::Header, read(header))?;
    let payload = keep(Part::Payload, read(payload))?;
    let signature_len = segment(signature, max)
        .map_err(|e| (Part::Signature, PartError::Segment(e)))?
        .len();
    if let Some(error) = refused {
        return Err(error);
    }
    Ok(Jwt {
        header,
        payload,
        signature_len,
    })
}

/// Parses a token. `max` bounds each decoded segment.
///
/// # Errors
///
/// [`CodecError::Invalid`] unless the input is three base64url segments whose
/// first two are JSON objects; [`CodecError::TooLarge`] past `max`;
/// [`CodecError::Refused`] for a header or claims the shared reader refuses
/// (module doc, "One JSON reader").
pub fn parse(input: &str, max: usize) -> Result<Jwt, CodecError> {
    let parts: Vec<&str> = input.trim().split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err(invalid("a token has three segments separated by dots"));
    };
    read_parts(header, payload, signature, max).map_err(|(part, e)| match e {
        PartError::Segment(e) => e,
        PartError::NotObject if part == Part::Header => invalid("the header is not a JSON object"),
        PartError::NotObject => invalid("the payload is not a JSON object"),
        PartError::Json(error) => CodecError::Refused(Refusal { part, error }),
    })
}

/// Most tokens [`find_in_headers`] returns for one message.
pub const MAX_FOUND: usize = 8;
/// Longest header value [`find_in_headers`] reads.
const MAX_VALUE: usize = 8 * 1024;
/// Longest token it decodes, per segment (also the cap on a name). The
/// token workbench uses the same cap (bn-1645).
pub const MAX_SEGMENT: usize = 16 * 1024;

/// A token found in a message's headers (bn-drg4). Unverified like every
/// [`Jwt`]: where it sits says nothing about whether it is genuine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundJwt {
    /// Where it was: `request header authorization`,
    /// `request cookie session`, `response set-cookie sid`. Printable.
    pub at: String,
    /// The decoded token, or why the shared reader refused it (a key
    /// twice, nesting too deep): such a token is listed, never dropped,
    /// and none of its values is read.
    pub token: Result<Jwt, Refusal>,
}

/// A name from the wire, safe to print: printable ASCII only, at most 64.
pub(crate) fn tidy(name: &[u8]) -> String {
    name.iter()
        .take(64)
        .map(|&b| {
            if b.is_ascii_graphic() {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect()
}

/// A token as the whole of `value`, or as its last word (`Bearer <token>`):
/// decoded, or refused by the shared reader. `None` when it is not a token.
fn token_in(value: &[u8]) -> Option<Result<Jwt, Refusal>> {
    let text = std::str::from_utf8(value).ok()?.trim().trim_matches('"');
    let word = text.rsplit(char::is_whitespace).next()?.trim_matches('"');
    if !(word.starts_with("eyJ") && looks_like(word)) {
        return None;
    }
    match parse(word, MAX_SEGMENT) {
        Ok(token) => Some(Ok(token)),
        Err(CodecError::Refused(refusal)) => Some(Err(refusal)),
        Err(_) => None,
    }
}

/// The JWTs in `headers` of the `side` (`request` or `response`).
///
/// They are the last word of `Authorization` and `Proxy-Authorization` (`Bearer <token>`), the
/// value of each cookie of `Cookie`, the first pair of `Set-Cookie`, and any
/// other header whose whole value is a token. At most [`MAX_FOUND`], in
/// header order. Decoding only: nothing is verified, and the signature is
/// never returned, only its size. A token the shared reader refuses is
/// returned with its [`Refusal`] in its place, never dropped.
#[must_use]
pub fn find_in_headers(headers: &crate::flow::Headers, side: &str) -> Vec<FoundJwt> {
    let mut found = Vec::new();
    let mut add = |at: String, value: &[u8]| {
        if found.len() < MAX_FOUND
            && let Some(token) = token_in(value)
        {
            found.push(FoundJwt { at, token });
        }
    };
    for header in headers {
        let value = header.value();
        if value.len() > MAX_VALUE {
            continue;
        }
        let name = header.name().to_ascii_lowercase();
        match name.as_slice() {
            b"cookie" => {
                for pair in value.split(|&b| b == b';') {
                    if let Some(eq) = pair.iter().position(|&b| b == b'=') {
                        let cookie = pair[..eq].trim_ascii();
                        add(
                            format!("{side} cookie {}", tidy(cookie)),
                            pair[eq + 1..].trim_ascii(),
                        );
                    }
                }
            }
            b"set-cookie" => {
                let first = value.split(|&b| b == b';').next().unwrap_or_default();
                if let Some(eq) = first.iter().position(|&b| b == b'=') {
                    add(
                        format!("{side} set-cookie {}", tidy(first[..eq].trim_ascii())),
                        first[eq + 1..].trim_ascii(),
                    );
                }
            }
            _ => add(format!("{side} header {}", tidy(&name)), value),
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn token(header: &str, payload: &str, sig: &[u8]) -> String {
        let e = |b: &[u8]| b64::encode(b, true, 1 << 20).expect("small");
        format!(
            "{}.{}.{}",
            e(header.as_bytes()),
            e(payload.as_bytes()),
            e(sig)
        )
    }

    #[test]
    fn finds_tokens_in_authorization_cookie_and_set_cookie_only_when_whole() {
        use crate::flow::Headers;
        let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#, b"sig");
        let mut h = Headers::default();
        h.push(
            b"Authorization".to_vec(),
            format!("Bearer {t}").into_bytes(),
        );
        h.push(
            b"Cookie".to_vec(),
            format!("a=1; sid={t}; b=\"{t}\"; c=eyJnope").into_bytes(),
        );
        h.push(
            b"Set-Cookie".to_vec(),
            format!("tok={t}; HttpOnly").into_bytes(),
        );
        h.push(
            b"X-Other".to_vec(),
            b"hello eyJhbGciOiJIUzI1NiJ9.e30".to_vec(),
        );
        h.push(b"Authorization".to_vec(), b"Basic dXNlcjpwYXNz".to_vec());
        let at: Vec<String> = find_in_headers(&h, "request")
            .into_iter()
            .map(|f| f.at)
            .collect();
        assert_eq!(
            at,
            [
                "request header authorization",
                "request cookie sid",
                "request cookie b",
                "request set-cookie tok",
            ]
        );
        // A signature is a size, never a value.
        let found = find_in_headers(&h, "request");
        assert_eq!(found[0].token.as_ref().expect("decoded").signature_len, 3);
        // An oversized value is not read, and the count is capped.
        let mut many = Headers::default();
        for i in 0..20 {
            many.push(format!("x-{i}").into_bytes(), t.clone().into_bytes());
        }
        assert_eq!(find_in_headers(&many, "response").len(), MAX_FOUND);
        let mut big = Headers::default();
        big.push(b"x".to_vec(), vec![b'a'; MAX_VALUE + 1]);
        assert_eq!(find_in_headers(&big, "request").len(), 0);
    }

    #[test]
    fn parses_claims_and_expiry() {
        let t = token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"1","exp":1700000000}"#,
            b"sig",
        );
        assert!(looks_like(&t));
        let jwt = parse(&t, 1 << 20).expect("valid");
        assert_eq!((jwt.alg(), jwt.typ()), (Some("HS256"), Some("JWT")));
        assert_eq!(jwt.exp(), Some(1_700_000_000));
        assert_eq!(jwt.time("exp").as_deref(), Some("2023-11-14T22:13:20Z"));
        assert_eq!(jwt.time("nbf"), None);
        assert_eq!(jwt.signature_len, 3);
    }

    /// bn-1yzh: `parse` reads through the shared reader, as `token decode`
    /// does: a key twice in the header or the claims is refused with
    /// `token decode`'s words, never read last-wins.
    #[test]
    fn a_duplicate_key_is_refused_as_token_decode_refuses_it() {
        let cases = [
            (
                r#"{"alg":"none","alg":"HS256"}"#,
                r#"{"sub":"a"}"#,
                Part::Header,
            ),
            (
                r#"{"alg":"HS256"}"#,
                r#"{"sub":"alice","sub":"admin"}"#,
                Part::Payload,
            ),
            (
                r#"{"alg":"HS256"}"#,
                r#"{"u":{"role":"a","role":"b"}}"#,
                Part::Payload,
            ),
        ];
        for (header, claims, part) in cases {
            let t = token(header, claims, b"sig");
            let want = Refusal {
                part,
                error: JsonError::Duplicate,
            };
            assert_eq!(
                parse(&t, 1 << 20),
                Err(CodecError::Refused(want)),
                "{claims}"
            );
            assert_eq!(want.kind(), "duplicate-key");
            // The words `token decode` says for the same token.
            let token_decode = crate::token::decode(&t).expect_err("refused");
            assert_eq!(want.to_string(), token_decode.to_string());
            assert_eq!(want.kind(), token_decode.kind());
            // A header search lists it, refused, in its place.
            let mut h = crate::flow::Headers::default();
            h.push(
                b"Authorization".to_vec(),
                format!("Bearer {t}").into_bytes(),
            );
            let found = find_in_headers(&h, "request");
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].at, "request header authorization");
            assert_eq!(found[0].token, Err(want));
        }
        // Junk before the refusal is still not a token.
        let bad = format!(
            "{}.!!.c2ln",
            b64::encode(br#"{"a":1,"a":2}"#, true, 99).expect("small")
        );
        assert!(matches!(
            parse(&bad, 1 << 20),
            Err(CodecError::Invalid { .. })
        ));
    }

    #[test]
    fn alg_none_has_an_empty_signature() {
        let t = token(r#"{"alg":"none"}"#, "{}", b"");
        assert!(t.ends_with('.'));
        assert_eq!(parse(&t, 1 << 20).expect("valid").signature_len, 0);
    }

    #[test]
    fn rejects_what_is_not_a_token() {
        for bad in [
            "a.b",
            "a.b.c.d",
            "..",
            "e30.e30",
            "bm90anNvbg.e30.",
            "W10.e30.",
        ] {
            assert!(parse(bad, 99).is_err(), "{bad}");
        }
        // Standard-alphabet characters never appear in a JWT.
        assert!(!looks_like("ab+/.cd.ef"));
    }

    proptest! {
        #[test]
        fn claims_round_trip(
            claims in proptest::collection::btree_map("[a-z]{1,8}", any::<i32>(), 0..6),
            sig in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let payload = serde_json::to_string(&claims).expect("map");
            let t = token(r#"{"alg":"HS256"}"#, &payload, &sig);
            let jwt = parse(&t, 1 << 20).expect("valid");
            let expect: Map<String, Value> = claims.iter().map(|(k, v)| (k.clone(), Value::from(*v))).collect();
            prop_assert_eq!(jwt.payload, expect);
            prop_assert_eq!(jwt.signature_len, sig.len());
        }

        #[test]
        fn never_panics(text in ".{0,200}") {
            let _ = parse(&text, 64);
        }
    }
}
