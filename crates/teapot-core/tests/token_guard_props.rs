//! Property tests for the token guard `select::left_in` (bn-2dyp).
//!
//! `left_in` is the one test of whether a request still carries a token
//! (or its signature on its own) after the copies were replaced; `token
//! attack` and `token edit|sign --apply` refuse the send when it says yes.
//! Its review (bn-2r2w, cr-1z5kn3) took five rounds because each fix opened
//! another composed-encoding bypass. These tests build the encodings at
//! random instead of one reproducer at a time:
//!
//! - **Chains.** 1 to 8 steps (and 9 to 11 for the depth bound) of the
//!   guard's codec set, in any order: percent (every byte, a random run of
//!   bytes, or a few bytes; mixed-case escapes), JSON (a string, an object
//!   value or key, an array; minimal or `\uXXXX` escapes), base64 (standard
//!   or URL-safe alphabet, padded or not, MIME-wrapped at a random width
//!   with any run of bytes `skipped_inside_run` takes as the line break).
//!   A chain wraps the whole token or its signature alone.
//! - **Places.** The chain output goes into a query value, a header value
//!   (alone, after a word, before a word, a cookie), a form field, a JSON
//!   body value or a raw body, among random text, base64-looking text
//!   included.
//! - **The properties.** A chain within the depth is refused as a copy
//!   (`token-in-*`); a chain past it as `token-unchecked-part` (`TooDeep`);
//!   a request with no token in any body up to the cap (form, JSON, words,
//!   base64, percent, binary, other tokens in chains) is accepted.
//! - **The display** (bn-13bjk). Output is held to the guard's contract:
//!   for any chain, at any place in a shown field, when `left_in` does not
//!   accept the field, `withhold_text` shows none of the token (the guard
//!   finds no copy in what it shows), and `withhold_tokens` withholds a
//!   claim that holds it or its signature; a claim `left_in` accepts is
//!   shown as it is.
//!
//! The default run is bounded (a few seconds in a debug build). A longer
//! run is behind an environment variable:
//!
//! ```sh
//! TEAPOT_TOKEN_GUARD_CASES=20000 cargo nextest run -p teapot-core --test token_guard_props
//! ```
//!
//! `TEAPOT_TOKEN_GUARD_CASES` is the case count of each chain property (the
//! acceptance property runs a quarter of it; the cap test has no cases).
//! A failing case is saved to `token_guard_props.proptest-regressions` and
//! replays first on every run.

#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::cast_possible_truncation,
    reason = "tests: seeded numbers are cut to the size wanted"
)]

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use proptest::prelude::*;
use teapot_core::flow::Headers;
use teapot_core::token::select::{
    FIELD_WITHHELD, Gap, Left, MAX_BODY_SCAN, MAX_DECODE_DEPTH, Message, TOKEN_SHOWN, WITHHELD,
    left_in, withhold_text, withhold_tokens,
};

/// Cases of each chain property; `TEAPOT_TOKEN_GUARD_CASES` overrides.
const DEFAULT_CASES: u32 = 160;

fn cases() -> u32 {
    std::env::var("TEAPOT_TOKEN_GUARD_CASES")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(DEFAULT_CASES)
}

fn config(divisor: u32) -> ProptestConfig {
    ProptestConfig {
        cases: (cases() / divisor).max(8),
        ..ProptestConfig::default()
    }
}

// ---- a small seeded generator, so a layer is plain data ------------------

/// splitmix64: a layer holds a seed, so a case shrinks and replays as data.
struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

// ---- the codecs ----------------------------------------------------------

/// One codec of the guard's set, applied to the text a chain has so far.
#[derive(Debug, Clone)]
enum Layer {
    /// Percent-encoding. `how` 0: every byte; 1: runs of bytes; 2: a few
    /// bytes. A `%` is always escaped, so one decoding round undoes exactly
    /// this layer (a raw `%41` left inside would be decoded early, and the
    /// chain would be shorter than it says).
    Percent { seed: u64, how: u8 },
    /// JSON text: `shape` 0 a string, 1 an object value, 2 an object key,
    /// 3 an array; `escape` 0 minimal, 1 every character as `\uXXXX`,
    /// 2 a mix.
    Json { seed: u64, shape: u8, escape: u8 },
    /// Base64, MIME-wrapped when `mime` has a line width.
    Base64 {
        url: bool,
        pad: bool,
        mime: Option<(usize, u64)>,
    },
}

/// A layer may not grow the text past this: a pile of percent layers over
/// every byte would reach the body cap, which is a different property (the
/// bounds). Past it, the step is base64 instead: always one step the guard
/// must take (a JSON string with little to escape, or a percent layer over
/// text with little to escape, can be read through by the codec under it).
const GROWTH_CAP: usize = 24 * 1024;

/// Bytes the guard skips inside a base64 run (`skipped_inside_run`).
const SKIPPED: [u8; 6] = [b'\t', b'\n', 0x0b, 0x0c, b'\r', b' '];

fn apply(layer: &Layer, input: &[u8]) -> Vec<u8> {
    let out = apply_one(layer, input);
    if out.len() <= GROWTH_CAP {
        return out;
    }
    apply_one(
        &Layer::Base64 {
            url: false,
            pad: false,
            mime: None,
        },
        input,
    )
}

fn apply_one(layer: &Layer, input: &[u8]) -> Vec<u8> {
    match layer {
        Layer::Percent { seed, how } => percent(input, *seed, *how),
        Layer::Json {
            seed,
            shape,
            escape,
        } => json(input, *seed, *shape, *escape),
        Layer::Base64 { url, pad, mime } => base64(input, *url, *pad, *mime),
    }
}

fn percent(input: &[u8], seed: u64, how: u8) -> Vec<u8> {
    let mut rng = Rng(seed);
    // The last byte is always escaped, so a token's tail (its signature) is
    // not readable until this layer is undone: a layer that left a part of
    // the token raw would be no decoding step for that part.
    let forced = input.len().saturating_sub(1);
    // `how` 1 alternates raw and escaped runs of 1 to 9 bytes; `how` 2
    // escapes every eighth byte from a seeded start and a few more. Either
    // way no run of raw bytes is long enough to hold what a base64 run
    // needs, so undoing the layer is a step, never skipped by luck.
    let start = rng.below(8);
    let mut run_left = 0usize;
    let mut run_on = rng.chance(2);
    let mut out = String::new();
    for (i, &b) in input.iter().enumerate() {
        let encode = b == b'%'
            || i == forced
            || match how {
                0 => true,
                1 => {
                    if run_left == 0 {
                        run_left = 1 + rng.below(9);
                        run_on = !run_on;
                    }
                    run_left -= 1;
                    run_on
                }
                _ => i % 8 == start || rng.chance(12),
            };
        if encode {
            let hex = |nibble: u8, rng: &mut Rng| {
                let c = b"0123456789ABCDEF"[usize::from(nibble)] as char;
                if rng.chance(2) {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            };
            out.push('%');
            out.push(hex(b >> 4, &mut rng));
            out.push(hex(b & 15, &mut rng));
        } else {
            out.push(b as char);
        }
    }
    out.into_bytes()
}

/// `text` as the inside of a JSON string.
fn json_escaped(text: &str, seed: u64, escape: u8) -> String {
    let mut rng = Rng(seed);
    let mut out = String::new();
    // The last character is always escaped: a JSON string whose text needs
    // no escape reads the same raw, so it would be no decoding step at all
    // (and a token's tail, its signature, must not be readable before).
    let forced = text.chars().count().saturating_sub(1);
    for (i, c) in text.chars().enumerate() {
        let all = i == forced
            || match escape {
                0 => false,
                1 => true,
                _ => rng.chance(2),
            };
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' if all && rng.chance(2) => out.push_str("\\/"),
            c if all || u32::from(c) < 0x20 => {
                let upper = rng.chance(2);
                let _ = if upper {
                    write!(out, "\\u{:04X}", u32::from(c))
                } else {
                    write!(out, "\\u{:04x}", u32::from(c))
                };
            }
            c => out.push(c),
        }
    }
    out
}

fn json(input: &[u8], seed: u64, shape: u8, escape: u8) -> Vec<u8> {
    let text = String::from_utf8(input.to_vec()).expect("every layer makes ASCII");
    let inner = json_escaped(&text, seed, escape);
    match shape {
        0 => format!("\"{inner}\""),
        1 => format!(r#"{{"id":7,"k":"{inner}","ok":true}}"#),
        2 => format!(r#"{{"{inner}":1}}"#),
        _ => format!(r#"["x",["{inner}"],null]"#),
    }
    .into_bytes()
}

fn base64(input: &[u8], url: bool, pad: bool, mime: Option<(usize, u64)>) -> Vec<u8> {
    let text = match (url, pad) {
        (false, true) => STANDARD.encode(input),
        (false, false) => STANDARD_NO_PAD.encode(input),
        (true, true) => URL_SAFE.encode(input),
        (true, false) => URL_SAFE_NO_PAD.encode(input),
    }
    .into_bytes();
    let Some((width, seed)) = mime else {
        return text;
    };
    let mut rng = Rng(seed);
    let mut out = Vec::new();
    for (i, line) in text.chunks(width).enumerate() {
        if i > 0 {
            // Any run of the bytes a base64 run skips: a CRLF, or one to
            // three of any of them.
            for _ in 0..=rng.below(3) {
                out.push(SKIPPED[rng.below(SKIPPED.len())]);
            }
        }
        out.extend_from_slice(line);
    }
    if rng.chance(3) {
        out.push(SKIPPED[rng.below(SKIPPED.len())]);
    }
    out
}

/// `plain` through `chain`, innermost layer first.
fn wrap(plain: &[u8], chain: &[Layer]) -> Vec<u8> {
    chain
        .iter()
        .fold(plain.to_vec(), |text, layer| apply(layer, &text))
}

// ---- strategies ----------------------------------------------------------

fn layer() -> impl Strategy<Value = Layer> {
    prop_oneof![
        (any::<u64>(), 0u8..3).prop_map(|(seed, how)| Layer::Percent { seed, how }),
        (any::<u64>(), 0u8..4, 0u8..3).prop_map(|(seed, shape, escape)| Layer::Json {
            seed,
            shape,
            escape
        }),
        (
            any::<bool>(),
            any::<bool>(),
            proptest::option::of((
                prop_oneof![Just(76usize), Just(64), Just(4), 1usize..120],
                any::<u64>()
            )),
        )
            .prop_map(|(url, pad, mime)| Layer::Base64 { url, pad, mime }),
        // Base64 twice as often as the rest: it is the codec with the
        // most ways to go wrong (alphabets, padding, alignment, wrapping).
        (any::<bool>(), any::<bool>()).prop_map(|(url, pad)| Layer::Base64 {
            url,
            pad,
            mime: None
        }),
    ]
}

/// A token with a random payload and a signature long enough to be looked
/// for on its own.
fn token() -> impl Strategy<Value = (String, String)> {
    token_salted(0)
}

/// [`token`], its signature drawn from a stream of its own: a token that
/// is another one, never the same.
fn token_salted(salt: u64) -> impl Strategy<Value = (String, String)> {
    (
        "[a-z0-9]{3,12}",
        // The signature's bytes come from a seed, so a failing case shrinks
        // to a seed and not to a run of one byte: a periodic text (`AAAA`)
        // reads as itself at other alignments, and would hide a real step.
        (any::<u64>(), 16usize..48),
        prop_oneof![
            Just(r#"{"alg":"HS256","typ":"JWT"}"#),
            Just(r#"{"alg":"RS256"}"#)
        ],
    )
        .prop_map(move |(sub, (seed, len), header)| {
            let e = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
            let mut rng = Rng(seed ^ salt);
            let sig: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let payload = format!(r#"{{"sub":"{sub}","scope":"a b"}}"#);
            let signature = e(&sig);
            (
                format!(
                    "{}.{}.{signature}",
                    e(header.as_bytes()),
                    e(payload.as_bytes())
                ),
                signature,
            )
        })
}

/// Random text around a copy: words, numbers, base64-looking runs.
fn junk() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{1,8}",
        "[0-9]{1,6}",
        "[A-Za-z0-9+/_-]{4,60}",
        "[A-Za-z0-9+/]{4,40}={0,2}",
        Just(String::new()),
    ]
}

#[derive(Debug, Clone)]
enum Place {
    Query,
    /// A path segment of the target.
    Path,
    /// `variant` 0 the value alone, 1 after a word, 2 before a word,
    /// 3 a cookie among others.
    Header {
        variant: u8,
    },
    Form,
    JsonBody {
        nest: u8,
    },
    Raw {
        variant: u8,
    },
}

fn place() -> impl Strategy<Value = Place> {
    prop_oneof![
        Just(Place::Query),
        Just(Place::Path),
        (0u8..4).prop_map(|variant| Place::Header { variant }),
        Just(Place::Form),
        (0u8..3).prop_map(|nest| Place::JsonBody { nest }),
        (0u8..3).prop_map(|variant| Place::Raw { variant }),
    ]
}

/// A request with the chain output `enc` at `place`, among `junk` and
/// `delim` text; and how many decoding steps the place itself adds.
struct Built {
    headers: Headers,
    target: Vec<u8>,
    body: Option<Vec<u8>>,
    /// Steps of the guard before the chain's own: a JSON body is one.
    extra_steps: usize,
}

fn build(place: &Place, enc: &[u8], junk: &[String], delim: usize) -> Built {
    let word = |i: usize| junk.get(i).cloned().unwrap_or_else(|| "x".to_owned());
    // Joined by a space, a comma, a colon, a tab, or glued (no byte between).
    let sep = [" ", ", ", "; ", " | ", ":", "\t", ""][delim % 7];
    let mut headers = Headers::default();
    headers.push(b"Host".to_vec(), b"api.test".to_vec());
    let mut target = b"/v1/me".to_vec();
    let mut body = None;
    let mut extra_steps = 0;
    let enc_text = String::from_utf8_lossy(enc).into_owned();
    match place {
        Place::Query => {
            target.extend_from_slice(format!("?a={}&t=", word(0)).as_bytes());
            target.extend_from_slice(enc);
            target.extend_from_slice(format!("&b={}", word(1)).as_bytes());
        }
        Place::Path => {
            target = [b"/v1/".as_slice(), enc, b"/me"].concat();
        }
        Place::Header { variant } => {
            let variant = *variant;
            let value: Vec<u8> = match variant {
                0 => enc.to_vec(),
                1 => [format!("{}{sep}", word(0)).as_bytes(), enc].concat(),
                2 => [enc, format!("{sep}{}", word(1)).as_bytes()].concat(),
                _ => [
                    format!("a={}; sid=", word(0)).as_bytes(),
                    enc,
                    format!("; z={}", word(1)).as_bytes(),
                ]
                .concat(),
            };
            let name: &[u8] = if variant == 3 { b"Cookie" } else { b"X-Auth" };
            headers.push(name.to_vec(), value);
        }
        Place::Form => {
            headers.push(
                b"Content-Type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            );
            body = Some(
                [
                    format!("a={}&tok=", word(0)).as_bytes(),
                    enc,
                    format!("&b={}", word(1)).as_bytes(),
                ]
                .concat(),
            );
        }
        Place::JsonBody { nest } => {
            headers.push(b"Content-Type".to_vec(), b"application/json".to_vec());
            let leaf = serde_json::Value::String(enc_text);
            let mut value = serde_json::json!({ "a": word(0), "t": leaf, "z": [1, word(1)] });
            for _ in 0..*nest {
                value = serde_json::json!({ "outer": [value] });
            }
            body = Some(serde_json::to_vec(&value).unwrap());
            // The body is JSON the guard reads as one step; `nest` objects
            // are read in the same step.
            extra_steps = 1;
        }
        Place::Raw { variant } => {
            let variant = *variant;
            body = Some(match variant {
                0 => enc.to_vec(),
                1 => [format!("{}{sep}", word(0)).as_bytes(), enc].concat(),
                _ => [
                    format!("{}{sep}", word(0)).as_bytes(),
                    enc,
                    format!("{sep}{}", word(1)).as_bytes(),
                ]
                .concat(),
            });
        }
    }
    Built {
        headers,
        target,
        body,
        extra_steps,
    }
}

fn ask(built: &Built, text: &str) -> Result<(), Left> {
    left_in(
        Message {
            headers: &built.headers,
            target: Some(&built.target),
            body: built.body.as_deref(),
            body_whole: true,
            pending: false,
        },
        text,
    )
}

fn shown(built: &Built) -> String {
    format!(
        "headers {:?}\ntarget {:?}\nbody {:?}",
        built.headers,
        String::from_utf8_lossy(&built.target),
        built.body.as_deref().map(String::from_utf8_lossy)
    )
}

// ---- the chain properties ------------------------------------------------

proptest! {
    #![proptest_config(config(1))]

    /// A copy under 1 to 8 steps of codecs, whole or its signature alone, at
    /// any place, is refused as a copy.
    #[test]
    fn a_copy_in_a_chain_within_the_depth_is_refused(
        (text, signature) in token(),
        signature_only in any::<bool>(),
        mut chain in proptest::collection::vec(layer(), 1..=MAX_DECODE_DEPTH),
        place in place(),
        junk in proptest::collection::vec(junk(), 2),
        delim in 0usize..7,
    ) {
        let plain = if signature_only { &signature } else { &text };
        // The place may add a step of its own (a JSON body).
        if matches!(place, Place::JsonBody { .. }) {
            chain.truncate(MAX_DECODE_DEPTH - 1);
        }
        let enc = wrap(plain.as_bytes(), &chain);
        let built = build(&place, &enc, &junk, delim);
        let steps = chain.len() + built.extra_steps;
        prop_assert!(steps <= MAX_DECODE_DEPTH);
        let got = ask(&built, &text);
        prop_assert!(
            matches!(got, Err(Left::Copy(_))),
            "{got:?} for {chain:?} at {place:?} (signature only: {signature_only})\n{}",
            shown(&built)
        );
    }

    /// A chain of more than 8 steps is not read to its end, so it is refused
    /// as unchecked (never accepted, never a guess).
    #[test]
    fn a_chain_past_the_depth_is_unchecked(
        (text, signature) in token(),
        signature_only in any::<bool>(),
        mut chain in proptest::collection::vec(layer(), (MAX_DECODE_DEPTH + 1)..=(MAX_DECODE_DEPTH + 3)),
        base64_at in any::<proptest::sample::Index>(),
        place in place(),
        junk in proptest::collection::vec(junk(), 2),
        delim in 0usize..7,
    ) {
        // `find` reads a JSON body level and four percent rounds by itself,
        // and may name a copy through percent and JSON alone; a base64
        // layer is outside what it reads, so the verdict is the guard's.
        let at = base64_at.index(chain.len());
        chain[at] = Layer::Base64 { url: false, pad: false, mime: None };
        let plain = if signature_only { &signature } else { &text };
        let enc = wrap(plain.as_bytes(), &chain);
        let built = build(&place, &enc, &junk, delim);
        let got = ask(&built, &text);
        // A JSON string is read through where the text inside it is base64:
        // its quote ends the run, so that step may cost nothing, and a chain
        // with JSON in it may be read to its end within the depth. A body
        // that starts like JSON and does not parse (percent left a `{` first
        // and a `"` escaped) is unchecked for that reason. Never accepted
        // either way; and exactly past the depth without JSON in it.
        let want_unchecked = Err(Left::Unchecked(Gap::TooDeep));
        let ok = if chain.iter().any(|l| matches!(l, Layer::Json { .. })) {
            got.is_err()
        } else {
            got == want_unchecked
        };
        prop_assert!(ok, "{got:?} for {chain:?} at {place:?}\n{}", shown(&built));
    }
}

// ---- no token: no refusal ------------------------------------------------

/// Text with no token in it, of one kind a real request body has.
fn clean() -> impl Strategy<Value = Vec<u8>> {
    let word = "[a-zA-Z0-9]{1,10}";
    let base64_blob = (
        proptest::collection::vec(any::<u8>(), 0..1500),
        any::<bool>(),
        any::<bool>(),
        proptest::option::of((1usize..100, any::<u64>())),
    )
        .prop_map(|(bytes, url, pad, mime)| base64(&bytes, url, pad, mime));
    let other_token = (
        token_salted(0x5EED_0FA0_7E57_0001),
        proptest::collection::vec(layer(), 0..=4),
        "[a-z]{1,6}",
    )
        .prop_map(|((other, _), chain, name)| {
            let enc = wrap(other.as_bytes(), &chain);
            [format!("{name}=").as_bytes(), &enc].concat()
        });
    prop_oneof![
        // A form.
        proptest::collection::vec((word, "[a-zA-Z0-9%._~+ -]{0,30}"), 0..12).prop_map(|pairs| {
            pairs
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&")
                .into_bytes()
        }),
        // JSON.
        proptest::collection::vec(("[a-z]{1,8}", "[ -~]{0,40}"), 0..10).prop_map(|pairs| {
            serde_json::to_vec(
                &pairs
                    .into_iter()
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
            .unwrap()
        }),
        // Words.
        "[a-zA-Z0-9 .,;:!?\\n%-]{0,1500}".prop_map(String::into_bytes),
        // Base64 of random bytes, in any spelling.
        base64_blob,
        // A percent-encoded text.
        "[ -~]{0,200}".prop_map(|s| percent(s.as_bytes(), 3, 0)),
        // Binary, never starting like JSON.
        proptest::collection::vec(any::<u8>(), 0..800).prop_map(|mut v| {
            v.insert(0, b'#');
            v
        }),
        // Another token, in a chain.
        other_token,
    ]
}

proptest! {
    #![proptest_config(config(4))]

    /// A request with no copy of the token is accepted whatever it holds:
    /// no refusal as a copy, none as unchecked (no budget hit).
    #[test]
    fn a_request_without_the_token_is_accepted(
        (text, _) in token(),
        body in clean(),
        header in clean(),
        query in clean(),
    ) {
        let mut headers = Headers::default();
        let header_value = header.clone();
        headers.push(b"X-Data".to_vec(), header);
        headers.push(b"Authorization".to_vec(), b"Bearer AZaz09-_AZaz09-_".to_vec());
        let mut target = b"/v1/me?q=".to_vec();
        target.extend_from_slice(&query);
        let got = left_in(
            Message {
                headers: &headers,
                target: Some(&target),
                body: Some(&body),
                body_whole: true,
                pending: false,
            },
            &text,
        );
        let short = |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(400)]).into_owned();
        prop_assert_eq!(
            got,
            Ok(()),
            "\nbody {:?}\nheader {:?}\nquery {:?}",
            short(&body),
            short(&header_value),
            short(&query)
        );
    }
}

/// Bodies up to the cap, of each kind a big body has, are decoded whole and
/// accepted: the guard does not hit its depth or its decoded-byte budget
/// (4 times the cap) on a body under the cap with no token in it.
#[test]
fn a_body_up_to_the_cap_with_no_token_is_accepted() {
    let text = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"sub":"cap"}"#),
        URL_SAFE_NO_PAD.encode(b"a-signature-of-enough-bytes")
    );
    let mut rng = Rng(0xB0D1);
    let mut random = |n: usize| (0..n).map(|_| rng.next() as u8).collect::<Vec<u8>>();
    let cap = MAX_BODY_SCAN;
    let words = |n: usize, rng: &mut Rng| {
        let mut out = String::new();
        while out.len() < n {
            let len = 2 + rng.below(9);
            for _ in 0..len {
                out.push((b'a' + rng.below(26) as u8) as char);
            }
            out.push(if rng.chance(9) { '\n' } else { ' ' });
        }
        out.truncate(n);
        out.into_bytes()
    };
    let mut rng2 = Rng(7);
    let mut bodies: Vec<(&str, Vec<u8>)> = Vec::new();
    // Base64 of random bytes, as one line and wrapped at 76.
    let blob = random(cap * 3 / 4 - 16);
    let wrapped_blob = &blob[..blob.len() * 90 / 100];
    bodies.push(("base64 one line", STANDARD.encode(&blob).into_bytes()));
    bodies.push((
        "base64 wrapped",
        base64(wrapped_blob, false, true, Some((76, 5))),
    ));
    bodies.push(("base64 url", URL_SAFE_NO_PAD.encode(&blob).into_bytes()));
    // Percent-encoded text: one decoding round of a whole body.
    bodies.push(("percent all", percent(&words(cap / 3 - 8, &mut rng2), 1, 0)));
    // Words, which a run merges across its spaces.
    bodies.push(("words", words(cap, &mut rng2)));
    // Binary.
    let mut binary = random(cap);
    binary[0] = b'#';
    bodies.push(("binary", binary));
    // A JSON array of strings.
    let mut json = String::from("[");
    while json.len() < cap - 64 {
        let _ = write!(json, "\"{}\",", URL_SAFE_NO_PAD.encode(random(24)));
    }
    json.push_str("null]");
    bodies.push(("json", json.into_bytes()));
    // A form of many pairs.
    let mut form = String::new();
    while form.len() < cap - 64 {
        let _ = write!(form, "k={}&", URL_SAFE_NO_PAD.encode(random(12)));
    }
    bodies.push(("form", form.into_bytes()));
    for (name, body) in &bodies {
        assert!(body.len() <= cap, "{name}: {} bytes", body.len());
        let headers = Headers::default();
        let got = left_in(
            Message {
                headers: &headers,
                target: Some(b"/"),
                body: Some(body),
                body_whole: true,
                pending: false,
            },
            &text,
        );
        assert_eq!(got, Ok(()), "{name} ({} bytes)", body.len());
    }
}

// ---- the display: what the guard finds, no output shows (bn-13bjk) ------

/// `text` alone as a request header value, searched for `token`.
fn left_in_value(text: &[u8], token: &str) -> Result<(), Left> {
    let mut headers = Headers::default();
    headers.push(b"X-Shown".to_vec(), text.to_vec());
    left_in(
        Message {
            headers: &headers,
            target: Some(b"/"),
            body: None,
            body_whole: true,
            pending: false,
        },
        token,
    )
}

/// A field output shows (a path, a URL, a location, a message) with `enc`
/// in it among `junk`, by `variant`.
fn display_field(variant: u8, enc: &str, junk: &[String], delim: usize) -> String {
    let word = |i: usize| junk.get(i).cloned().unwrap_or_else(|| "x".to_owned());
    let sep = [" ", ", ", "; ", " | ", ":", "\t", ""][delim % 7];
    match variant {
        0 => format!("/v1/{enc}/me"),
        1 => format!("https://api.test/v1/me?a={}&t={enc}&b={}", word(0), word(1)),
        2 => format!("{}{sep}{enc}{sep}{}", word(0), word(1)),
        3 => format!("request header x-auth, {enc}"),
        _ => enc.to_owned(),
    }
}

/// The display property of [`a_chain_the_guard_finds_is_never_shown`] for
/// one case.
fn check_never_shown(
    text: &str,
    chain: &[Layer],
    variant: u8,
    junk: &[String],
    delim: usize,
) -> Result<(), TestCaseError> {
    let enc = String::from_utf8(wrap(text.as_bytes(), chain)).unwrap();
    let field = display_field(variant, &enc, junk, delim);
    let guard = left_in_value(field.as_bytes(), text);
    prop_assume!(guard.is_err());
    let shown = withhold_text(&field, &[]);
    let left = left_in_value(shown.as_bytes(), text);
    prop_assert!(
        !matches!(left, Err(Left::Copy(_))),
        "{left:?} for {chain:?}\nfield {field:?}\nshown {shown:?}"
    );
    prop_assert!(
        shown == FIELD_WITHHELD || shown.contains(TOKEN_SHOWN),
        "{chain:?}\nfield {field:?}\nshown {shown:?}"
    );
    // A part the fine split cannot cut out goes with its coarse part
    // (bn-1d8ix), here the whole path.
    if variant == 0 && shown != FIELD_WITHHELD && shown != TOKEN_SHOWN {
        prop_assert!(
            shown.starts_with("/v1/") && shown.ends_with("/me"),
            "{shown:?}"
        );
    }
    Ok(())
}

/// The shrunk cases of the two seeds in `token_guard_props.proptest-regressions`
/// (bn-1e7gs), as plain inputs, so they replay even if the strategies change
/// and a seed no longer makes them. MIME base64 whose line break falls after
/// the token's second dot: the part before it decodes to a token's shape,
/// the part after it to the signature alone, which no shape search sees.
#[test]
fn a_token_split_by_a_mime_line_break_is_never_shown() {
    let junk = ["a".to_owned(), "a".to_owned()];
    let cases = [
        (
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhYWEwMCIsInNjb3BlIjoiYSBiIn0.r_RP7Jvq4TzDpgn2ey8Zqw",
            vec![
                Layer::Percent {
                    seed: 5_741_878_966_646_260_226,
                    how: 2,
                },
                Layer::Base64 {
                    url: false,
                    pad: false,
                    mime: Some((116, 0)),
                },
            ],
        ),
        (
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhYWEwYTBhMGFhYSIsInNjb3BlIjoiYSBiIn0.r_RP7Jvq4TzDpgn2ey8Zqw",
            vec![Layer::Base64 {
                url: false,
                pad: false,
                mime: Some((92, 0)),
            }],
        ),
    ];
    for (text, chain) in &cases {
        for variant in 0..5 {
            for delim in 0..7 {
                let got = check_never_shown(text, chain, variant, &junk, delim);
                assert!(got.is_ok(), "{got:?}");
            }
        }
    }
}

proptest! {
    #![proptest_config(config(1))]

    /// A chain of any length the guard does not accept, in a shown field,
    /// is never shown: what `withhold_text` shows holds no copy by the
    /// guard's own search, and the parts around a withheld one stay.
    #[test]
    fn a_chain_the_guard_finds_is_never_shown(
        (text, _) in token(),
        chain in proptest::collection::vec(layer(), 1..=(MAX_DECODE_DEPTH + 3)),
        variant in 0u8..5,
        junk in proptest::collection::vec(junk(), 2),
        delim in 0usize..7,
    ) {
        check_never_shown(&text, &chain, variant, &junk, delim)?;
    }

    /// Another candidate under a chain the guard does not accept, whole or
    /// its signature alone, in a claim of the chosen token, is withheld.
    #[test]
    fn a_chain_the_guard_finds_is_withheld_from_a_claim(
        (text, signature) in token(),
        signature_only in any::<bool>(),
        chain in proptest::collection::vec(layer(), 1..=(MAX_DECODE_DEPTH + 3)),
        variant in 0u8..5,
        junk in proptest::collection::vec(junk(), 2),
        delim in 0usize..7,
    ) {
        let plain = if signature_only { &signature } else { &text };
        let enc = String::from_utf8(wrap(plain.as_bytes(), &chain)).unwrap();
        let field = display_field(variant, &enc, &junk, delim);
        prop_assume!(left_in_value(field.as_bytes(), &text).is_err());
        let mut claims = serde_json::Map::new();
        claims.insert("sub".to_owned(), serde_json::Value::from("alice"));
        claims.insert("t".to_owned(), serde_json::Value::from(field.as_str()));
        claims.insert(field.clone(), serde_json::Value::from(1));
        let shown = withhold_tokens(&claims, &[&text]);
        prop_assert_eq!(&shown["t"], WITHHELD, "{:?}\nfield {:?}", chain, field);
        prop_assert_eq!(&shown[format!("{WITHHELD} 1")], 1);
        prop_assert_eq!(&shown["sub"], "alice");
        prop_assert!(!shown.to_string().contains(&*field), "{shown}");
    }
}

proptest! {
    #![proptest_config(config(4))]

    /// A claim the guard accepts is shown as it is: the display withholds
    /// no more than the guard refuses (other tokens, base64, binary).
    #[test]
    fn a_claim_the_guard_accepts_is_shown(
        (text, _) in token(),
        body in clean(),
    ) {
        let field = String::from_utf8_lossy(&body).into_owned();
        prop_assume!(left_in_value(field.as_bytes(), &text).is_ok());
        let mut claims = serde_json::Map::new();
        claims.insert("t".to_owned(), serde_json::Value::from(field.as_str()));
        let shown = withhold_tokens(&claims, &[&text]);
        prop_assert_eq!(&shown["t"], &serde_json::Value::from(field.as_str()));
    }
}
