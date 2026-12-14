//! JWT: decode header and payload, show `alg` and expiry. Never verifies or signs
//! (the token workbench is 1.1).
//!
//! Owner: bn-3g0.
//!
//! A token is three base64url segments joined by dots; the first two decode to
//! JSON, the third is the signature, which is only measured, never checked.
//! Everything shown here comes from an unverified token: any party can write
//! any claim, so [`Jwt`] says nothing about whether the token is genuine.

use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{CodecError, Format, b64, check};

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

/// A decoded segment as a JSON object, or [`CodecError::Invalid`] with `what`.
pub(crate) fn object(bytes: &[u8], what: &'static str) -> Result<Map<String, Value>, CodecError> {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(invalid(what)),
    }
}

/// Parses a token. `max` bounds each decoded segment.
///
/// # Errors
///
/// [`CodecError::Invalid`] unless the input is three base64url segments whose
/// first two are JSON objects; [`CodecError::TooLarge`] past `max`.
pub fn parse(input: &str, max: usize) -> Result<Jwt, CodecError> {
    let parts: Vec<&str> = input.trim().split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err(invalid("a token has three segments separated by dots"));
    };
    let header = object(&segment(header, max)?, "the header is not a JSON object")?;
    let payload = object(&segment(payload, max)?, "the payload is not a JSON object")?;
    let signature_len = segment(signature, max)?.len();
    check(signature_len, max)?;
    Ok(Jwt {
        header,
        payload,
        signature_len,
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
    /// The decoded token.
    pub token: Jwt,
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

/// A token as the whole of `value`, or as its last word (`Bearer <token>`).
fn token_in(value: &[u8]) -> Option<Jwt> {
    let text = std::str::from_utf8(value).ok()?.trim().trim_matches('"');
    let word = text.rsplit(char::is_whitespace).next()?.trim_matches('"');
    (word.starts_with("eyJ") && looks_like(word))
        .then(|| parse(word, MAX_SEGMENT).ok())
        .flatten()
}

/// The JWTs in `headers` of the `side` (`request` or `response`).
///
/// They are the last word of `Authorization` and `Proxy-Authorization` (`Bearer <token>`), the
/// value of each cookie of `Cookie`, the first pair of `Set-Cookie`, and any
/// other header whose whole value is a token. At most [`MAX_FOUND`], in
/// header order. Decoding only: nothing is verified, and the signature is
/// never returned, only its size.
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
        assert_eq!(found[0].token.signature_len, 3);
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
