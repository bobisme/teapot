//! Auto-detection: ranked candidates with confidence, nesting up to three levels,
//! stopping at the size and depth limits (decode bombs).
//!
//! Owner: bn-3g0.
//!
//! Every format tries the input. A format that accepts it makes a candidate,
//! scored by how plausible the result is: JSON beats text, text beats binary,
//! and a structure only the format has (`%41`, `&amp;`, a token's three
//! segments) beats a string that merely happens to be valid base64 or hex.
//! Confidence is a whole percentage. Candidates under [`MIN_CONFIDENCE`] are
//! not reported.
//!
//! Each candidate is followed through nested layers (base64 of base64 of JSON)
//! while the next layer scores [`FOLLOW_CONFIDENCE`] or more and the output so
//! far is text that is not JSON, up to [`Limits::max_depth`] layers. The
//! candidate then says what stopped it, if a limit did. Output of every layer
//! is bounded by [`Limits::bound`] of the original input, so a bomb cannot
//! grow it.

use super::{CodecError, Decoded, Format, Kind, Limits, b64, decode_bounded, jwt, percent};

/// Candidates scoring less are not reported.
pub const MIN_CONFIDENCE: u8 = 30;
/// A nested layer is followed only when it scores at least this.
pub const FOLLOW_CONFIDENCE: u8 = 50;

/// What stopped a candidate's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The next layer was also decodable, but the depth limit was reached.
    Depth,
    /// The next layer would have passed the output size limit.
    Size,
}

impl Stop {
    /// The name used in JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Depth => "depth-limit",
            Self::Size => "size-limit",
        }
    }
}

/// One plausible decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The formats peeled off, outermost first (one to [`Limits::max_depth`]).
    pub chain: Vec<Format>,
    /// The bytes after the last layer.
    pub output: Vec<u8>,
    /// What they look like.
    pub kind: Kind,
    /// How plausible, 0 to 100: the lowest layer's score.
    pub confidence: u8,
    /// The token, when the last layer is a JWT.
    pub jwt: Option<jwt::Jwt>,
    /// What stopped the chain, if a limit did.
    pub stopped: Option<Stop>,
}

/// What detection found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Candidates, most plausible first.
    pub candidates: Vec<Candidate>,
    /// Set when a format accepted the input but its output passed the size
    /// limit, so it is missing from `candidates`.
    pub limited: Option<Stop>,
    /// Set when the input, or a layer under it (a JWT in base64, in
    /// percent-encoding), is a JWT whose header or claims the shared token
    /// reader refuses (a key twice, nesting too deep), so no candidate
    /// reads it as a token (bn-1yzh; any layer since bn-1u5ys). A duplicate
    /// key outranks a depth bound ([`jwt::Refusal::keep`]).
    pub refused: Option<jwt::Refusal>,
}

struct Layer {
    format: Format,
    decoded: Decoded,
    confidence: u8,
}

fn is_digits(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit())
}

/// Scores every format's reading of `input`, best first. The flag is set when
/// a format's output passed `bound`; a JWT the shared token reader refuses
/// goes to `refused` ([`Detection::refused`]).
fn layers(input: &str, bound: usize, refused: &mut Option<jwt::Refusal>) -> (Vec<Layer>, bool) {
    let mut found = Vec::new();
    let mut too_large = false;
    let mut add = |format: Format, confidence: fn(&Decoded, &str) -> u8| match decode_bounded(
        format, input, bound,
    ) {
        Ok(decoded) if !decoded.output.is_empty() => {
            let confidence = confidence(&decoded, input);
            if confidence >= MIN_CONFIDENCE {
                found.push(Layer {
                    format,
                    decoded,
                    confidence,
                });
            }
        }
        Err(CodecError::TooLarge { .. }) => too_large = true,
        Err(CodecError::Refused(refusal)) => jwt::Refusal::keep(refused, refusal),
        _ => {}
    };

    if jwt::looks_like(input) {
        add(Format::Jwt, |d, _| {
            if d.jwt.as_ref().is_some_and(|j| j.alg().is_some()) {
                99
            } else {
                70
            }
        });
    }
    if percent::escapes(input) > 0 {
        add(
            Format::Url,
            |d, _| {
                if d.kind == Kind::Binary { 45 } else { 90 }
            },
        );
    }
    if input.contains('&') {
        add(Format::Html, |d, i| {
            // Only a reference that was replaced counts; the text changed.
            if d.output == i.as_bytes() { 0 } else { 85 }
        });
    }
    let trimmed = input.trim();
    if trimmed.len() >= 4
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        let format = match b64::decode(trimmed, bound) {
            Ok((_, b64::Alphabet::UrlSafe)) => Format::Base64Url,
            _ => Format::Base64,
        };
        add(format, |d, i| {
            let t = i.trim();
            let well_formed = t.trim_end_matches('=').len() % 4 == 0 || t.ends_with('=');
            let plain_word = t.bytes().all(|b| b.is_ascii_alphabetic());
            match d.kind {
                Kind::Json => 95,
                Kind::Text => 80 - if well_formed { 0 } else { 10 },
                Kind::Binary if well_formed && t.len() >= 12 && !plain_word => 30,
                Kind::Binary => 0,
            }
        });
    }
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if digits.len() >= 2 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        add(Format::Hex, |d, i| match d.kind {
            Kind::Json => 90,
            Kind::Text if is_digits(i.trim()) => 40,
            Kind::Text => 75,
            Kind::Binary if i.trim().len() >= 8 && !is_digits(i.trim()) => 30,
            Kind::Binary => 0,
        });
    }
    let rank = |f: Format| {
        Format::ALL
            .iter()
            .position(|a| *a == f)
            .unwrap_or(usize::MAX)
    };
    found.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| rank(a.format).cmp(&rank(b.format)))
    });
    (found, too_large)
}

/// Follows a layer through the nested layers under it. A JWT refused in a
/// layer under it goes to `refused`.
fn follow(
    first: Layer,
    original_len: usize,
    limits: &Limits,
    refused: &mut Option<jwt::Refusal>,
) -> Candidate {
    let bound = limits.bound(original_len);
    let mut chain = vec![first.format];
    let mut confidence = first.confidence;
    let mut current = first.decoded;
    let mut stopped = None;
    // JSON is a finished reading; binary and tokens cannot nest.
    while current.kind == Kind::Text {
        let Ok(text) = std::str::from_utf8(&current.output) else {
            break;
        };
        let (next, too_large) = layers(text, bound, refused);
        let Some(best) = next.into_iter().find(|l| l.confidence >= FOLLOW_CONFIDENCE) else {
            if too_large {
                stopped = Some(Stop::Size);
            }
            break;
        };
        if chain.len() >= limits.max_depth {
            stopped = Some(Stop::Depth);
            break;
        }
        chain.push(best.format);
        confidence = confidence.min(best.confidence);
        current = best.decoded;
    }
    Candidate {
        chain,
        kind: current.kind,
        output: current.output,
        confidence,
        jwt: current.jwt,
        stopped,
    }
}

/// Finds the plausible decodings of `input`, most plausible first.
#[must_use]
pub fn detect(input: &str, limits: &Limits) -> Detection {
    let mut refused = None;
    let (top, too_large) = layers(input, limits.bound(input.len()), &mut refused);
    let mut candidates: Vec<Candidate> = top
        .into_iter()
        .map(|l| follow(l, input.len(), limits, &mut refused))
        .collect();
    candidates.sort_by_key(|c| std::cmp::Reverse(c.confidence));
    Detection {
        candidates,
        limited: too_large.then_some(Stop::Size),
        refused,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::codec_text::{encode, jwt as jwt_mod};

    fn enc(format: Format, text: &[u8]) -> String {
        encode(format, text, &Limits::default()).expect("small")
    }

    fn best(input: &str) -> Candidate {
        detect(input, &Limits::default())
            .candidates
            .into_iter()
            .next()
            .expect("something was detected")
    }

    #[test]
    fn base64_wrapped_json_is_detected() {
        let json = br#"{"user":"alice","admin":false}"#;
        for format in [Format::Base64, Format::Base64Url] {
            let found = best(&enc(format, json));
            // Text without `-` or `_` reads the same in both alphabets.
            assert!(
                found.chain == [Format::Base64] || found.chain == [format],
                "{format:?}: {:?}",
                found.chain
            );
            assert_eq!(
                (found.kind, found.output.as_slice()),
                (Kind::Json, &json[..])
            );
            assert!(found.confidence >= 90);
        }
    }

    #[test]
    fn a_jwt_is_detected_first() {
        let t = format!(
            "{}.{}.{}",
            enc(Format::Base64Url, br#"{"alg":"HS256","typ":"JWT"}"#),
            enc(Format::Base64Url, br#"{"sub":"42","exp":1700000000}"#),
            enc(Format::Base64Url, b"signature"),
        );
        let found = best(&t);
        assert_eq!(found.chain, [Format::Jwt]);
        assert_eq!(found.confidence, 99);
        let token = found.jwt.expect("token");
        assert_eq!(
            (token.alg(), token.exp()),
            (Some("HS256"), Some(1_700_000_000))
        );
        assert_eq!(jwt_mod::parse(&t, 1 << 20).expect("valid"), token);
    }

    #[test]
    fn layers_nest_and_stop_at_the_depth_limit() {
        let json = br#"{"a":[1,2,3]}"#;
        // Two layers over JSON: found with its whole chain.
        let two = enc(Format::Base64, enc(Format::Base64, json).as_bytes());
        let found = best(&two);
        assert_eq!(found.chain, [Format::Base64, Format::Base64]);
        assert_eq!((found.output.as_slice(), found.stopped), (&json[..], None));
        // Six layers: three are peeled and the chain says why it stopped.
        let mut text = enc(Format::Base64, json);
        for _ in 0..6 {
            text = enc(Format::Base64, text.as_bytes());
        }
        let found = best(&text);
        assert_eq!(found.chain.len(), 3);
        assert_eq!(found.stopped, Some(Stop::Depth));
    }

    #[test]
    fn mixed_layers_are_peeled_in_order() {
        let found = best(&enc(
            Format::Url,
            enc(Format::Base64, b"hello world").as_bytes(),
        ));
        assert_eq!(found.chain, [Format::Url, Format::Base64]);
        assert_eq!(found.output, b"hello world");
    }

    #[test]
    fn url_and_html_are_detected() {
        let found = best("name%3Dalice%26role%3Dadmin");
        assert_eq!(
            (found.chain, found.output),
            (vec![Format::Url], b"name=alice&role=admin".to_vec())
        );
        let found = best("&lt;script&gt;alert(1)&lt;/script&gt;");
        assert_eq!(found.chain, [Format::Html]);
        assert_eq!(found.output, b"<script>alert(1)</script>");
    }

    #[test]
    fn hex_is_detected_and_plain_text_is_not_a_decoding() {
        assert_eq!(best("68656c6c6f20776f726c64").chain, [Format::Hex]);
        for plain in ["hello world", "password", "", "a&b", "100%", "2024"] {
            let d = detect(plain, &Limits::default());
            assert!(
                d.candidates.iter().all(|c| c.confidence < 50),
                "{plain:?}: {:?}",
                d.candidates
            );
        }
    }

    #[test]
    fn output_bound_stops_a_decode_bomb() {
        let big = enc(Format::Base64, &vec![b'a'; 10_000]);
        let tight = Limits {
            max_output: 1_000,
            ..Limits::default()
        };
        let d = detect(&big, &tight);
        assert!(d.candidates.iter().all(|c| c.output.len() <= 1_000));
        assert_eq!(d.limited, Some(Stop::Size));
        // The ratio bounds too: 4 input bytes may become at most 8.
        let ratio = Limits {
            max_ratio: 2,
            ..Limits::default()
        };
        let d = detect("&#128512;&#128512;", &ratio);
        assert!(d.candidates.iter().all(|c| c.output.len() <= 36));
    }

    proptest! {
        #[test]
        fn detection_obeys_the_limits(text in ".{0,300}") {
            let limits = Limits { max_output: 500, ..Limits::default() };
            for c in detect(&text, &limits).candidates {
                prop_assert!(c.chain.len() <= limits.max_depth);
                prop_assert!(c.output.len() <= limits.bound(text.len()));
                prop_assert!(c.confidence >= MIN_CONFIDENCE);
            }
        }

        #[test]
        fn wrapped_text_is_found(text in "[ -~]{1,100}", layers in 1usize..4) {
            let mut wrapped = text;
            for _ in 0..layers {
                wrapped = enc(Format::Base64, wrapped.as_bytes());
            }
            let d = detect(&wrapped, &Limits::default());
            prop_assert!(d.candidates.iter().any(|c| c.chain.len() <= 3));
        }
    }
}
