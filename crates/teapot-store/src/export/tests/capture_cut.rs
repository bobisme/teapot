//! bn-3ds12: a body that is not whole (cut at capture, ended early, or cut
//! by the read bound) has the tail a secret could straddle withheld, and
//! the rest redacted (`Redactor::cut_body_bytes`). A credential,
//! in each spelling the redactor reads (HTML character references, percent
//! escapes, JSON `\u` escapes) and with a mask the formats make inside it,
//! cut at every offset, leaves no 4-byte piece in any export: HAR, curl,
//! `HTTPie` and raw with redaction, and the redacted message the findings
//! export embeds with `--bodies`. A whole body is untouched by the rule.

use std::collections::BTreeSet;

use proptest::prelude::*;
use teapot_core::flow::{Body, BodyRef, Completeness, Delivery, Flow, Scheme, WireBytes};

use super::super::msg::{self, View};
use super::super::redact::{RedactMessage as _, Redactor, WITHHELD_NOT_WHOLE};
use super::super::{Bodies, ExportBody, ExportItem, ExportOptions, Format, RawPart, render};
use super::fixtures::{make_flow, request, response};

/// Bytes of a secret: letters no filler, host or HAR field name strings
/// four of together, so a 4-byte piece found in an export is the secret's.
const SECRET_BYTES: &[u8] = b"QXZJVKqxzjvk";
const SECRET_UPPER: &[u8] = b"QXZJVK";

/// Text around the secret: no byte of [`SECRET_BYTES`].
const FILLER: &str = "the old man sat on a bench. ";

/// How a body reached the export not whole.
#[derive(Debug, Clone, Copy)]
pub(super) enum Cut {
    /// Cut at the capture cap.
    Truncated,
    /// The peer stopped sending.
    Interrupted,
    /// Captured whole, cut by the export's read bound.
    Read,
}

/// The credential, in parts: each part's text, and whether it is secret.
type Credential = Vec<(String, bool)>;

fn credential() -> impl Strategy<Value = Credential> {
    let word = |alphabet: &'static [u8], len: std::ops::RangeInclusive<usize>| {
        proptest::collection::vec(proptest::sample::select(alphabet), len)
            .prop_map(|b| String::from_utf8(b).expect("ascii"))
    };
    let open = |t: &str| (t.to_owned(), false);
    prop_oneof![
        word(SECRET_BYTES, 8..=60).prop_map(move |pw| vec![
            open("https://admin:"),
            (pw, true),
            open("@db.internal/x"),
        ]),
        word(SECRET_BYTES, 8..=60).prop_map(move |pw| vec![
            open("https://admin:"),
            (pw, true),
            open("%40db.internal/x"),
        ]),
        // An apostrophe, a user-information byte, inside the password
        // (review cr-2teoo3, th-2zbh3m).
        (word(SECRET_BYTES, 4..=40), word(SECRET_BYTES, 4..=40)).prop_map(move |(a, b)| vec![
            open("https://admin:"),
            (a, true),
            open("'"),
            (b, true),
            open("@db.internal/x"),
        ]),
        // A mask the formats make inside the password (review cr-2teoo3).
        (
            word(SECRET_BYTES, 4..=30),
            word(SECRET_UPPER, 16..=16),
            word(SECRET_BYTES, 4..=30)
        )
            .prop_map(move |(a, key, b)| vec![
                open("https://admin:"),
                (a, true),
                (format!("AKIA{key}"), true),
                (b, true),
                open("@db.internal/x"),
            ]),
        word(SECRET_UPPER, 16..=16).prop_map(|rest| vec![(format!("AKIA{rest}"), true)]),
        word(SECRET_BYTES, 8..=40)
            .prop_map(move |token| vec![open("Authorization: Bearer "), (token, true),]),
    ]
}

/// How the credential is written in the body.
#[derive(Debug, Clone, Copy)]
enum Spelling {
    /// As it is, in an HTML page.
    Html,
    /// Every byte a decimal character reference, in an HTML page.
    HtmlDecimal,
    /// Every byte a hex character reference, in an HTML page.
    HtmlHex,
    /// As it is (a space as `+`), in a form.
    Form,
    /// Every byte percent-escaped, in a form.
    FormPercent,
    /// Every byte a `\u` escape, in a JSON string.
    JsonEscape,
}

fn spell(text: &str, spelling: Spelling) -> String {
    let each = |f: &dyn Fn(u8) -> String| text.bytes().map(f).collect::<String>();
    match spelling {
        Spelling::Html => text.to_owned(),
        Spelling::HtmlDecimal => each(&|b| format!("&#{b};")),
        Spelling::HtmlHex => each(&|b| format!("&#x{b:x};")),
        Spelling::Form => text.replace(' ', "+"),
        Spelling::FormPercent => each(&|b| format!("%{b:02X}")),
        Spelling::JsonEscape => each(&|b| format!("\\u{b:04x}")),
    }
}

/// A body with `credential` spelled after `filler` bytes of filler: the
/// bytes, the content type, where the credential starts and ends, and the
/// written secret parts.
fn page(
    spelling: Spelling,
    filler: usize,
    credential: &Credential,
) -> (Vec<u8>, &'static str, usize, usize, Vec<String>) {
    let lead: String = FILLER.repeat(filler / FILLER.len() + 1)[..filler].to_owned();
    let written: String = credential.iter().map(|(t, _)| spell(t, spelling)).collect();
    let secrets = credential
        .iter()
        .filter(|(_, secret)| *secret)
        .map(|(t, _)| spell(t, spelling))
        .collect();
    let (head, tail, content_type) = match spelling {
        Spelling::Html | Spelling::HtmlDecimal | Spelling::HtmlHex => (
            format!("<html><body><p>{lead} "),
            format!(" {FILLER}</p></body></html>"),
            "text/html; charset=utf-8",
        ),
        Spelling::Form | Spelling::FormPercent => (
            format!("a=1&note={}&v=", lead.replace(' ', "+")),
            "&b=2".to_owned(),
            "application/x-www-form-urlencoded",
        ),
        Spelling::JsonEscape => (
            format!(r#"{{"note":"{lead} "#),
            format!(r#" {FILLER}","b":2}}"#),
            "application/json",
        ),
    };
    let body = format!("{head}{written}{tail}");
    (
        body.into_bytes(),
        content_type,
        head.len(),
        head.len() + written.len(),
        secrets,
    )
}

/// A flow whose request and response carry `full` cut to `stored` bytes
/// (whole with no `cut`), and the bodies an export reads for it.
pub(super) fn flow(
    full: &[u8],
    stored: usize,
    cut: Option<Cut>,
    content_type: &str,
) -> (Flow, Bodies) {
    let fields: &[(&[u8], &[u8])] = &[
        (b"Host", b"app.test"),
        (b"Content-Type", content_type.as_bytes()),
    ];
    let mut req = request("POST", b"/submit", "HTTP/1.1", fields, Some(full));
    let mut resp = response(200, "OK", &fields[1..], Some(full));
    let body = match cut {
        None | Some(Cut::Read) => Body::complete_bytes(full.to_vec()),
        Some(cut @ (Cut::Truncated | Cut::Interrupted)) => Body {
            content: BodyRef::Bytes(WireBytes(full[..stored].to_vec())),
            captured_len: stored as u64,
            observed_len: Some(if matches!(cut, Cut::Truncated) {
                full.len() as u64
            } else {
                stored as u64
            }),
            completeness: if matches!(cut, Cut::Truncated) {
                Completeness::Truncated
            } else {
                Completeness::Interrupted
            },
            delivery: Delivery::Buffered,
        },
    };
    req.body = Some(body.clone());
    resp.body = Some(body);
    let bodies = if matches!(cut, Some(Cut::Read)) {
        let read = ExportBody {
            bytes: full[..stored].to_vec(),
            cut: true,
        };
        Bodies {
            request: Some(read.clone()),
            response: Some(read),
            ..Bodies::default()
        }
    } else {
        Bodies::default()
    };
    (
        make_flow(1, Scheme::Https, "app.test", 443, req, Some(resp)),
        bodies,
    )
}

/// Every redacted export of `flow`, and the redacted request and response
/// bodies as the findings export embeds them.
pub(super) fn exports(flow: &Flow, bodies: &Bodies) -> Vec<(String, Vec<u8>)> {
    let item = [ExportItem { flow, bodies }];
    let mut out = Vec::new();
    for format in Format::ALL {
        let parts: &[RawPart] = if format == Format::Raw {
            &[RawPart::Request, RawPart::Response]
        } else {
            &[RawPart::Request]
        };
        for &part in parts {
            let mut options = ExportOptions::for_format(format);
            options.redactor = Some(Redactor::standard());
            options.raw_part = part;
            let rendered = render(format, &item, &options).expect("renders");
            out.push((format!("{format} {part:?}"), rendered.bytes));
        }
    }
    let (mut request, response) = msg::exchange(flow, bodies, View::Upstream);
    let mut messages = vec![("findings request", &mut request)];
    let mut response = response.expect("a response");
    messages.push(("findings response", &mut response));
    for (name, m) in messages {
        Redactor::standard().message(m);
        let bytes = m
            .body
            .as_ref()
            .and_then(|b| b.bytes.clone())
            .unwrap_or_default();
        out.push((name.to_owned(), bytes));
    }
    out
}

/// The 4-byte pieces an export must not hold: every piece of each secret
/// as decoded, and every piece of each secret as written that the body
/// holds nowhere else (`&#11` of a reference is in `https` as written too).
fn forbidden(full: &[u8], credential: &Credential, written: &[String]) -> BTreeSet<Vec<u8>> {
    let mut rest = full.to_vec();
    for w in written {
        if let Some(at) = find(&rest, w.as_bytes()) {
            rest.splice(at..at + w.len(), *b" ");
        }
    }
    let elsewhere: BTreeSet<&[u8]> = rest.windows(4).collect();
    let decoded = credential
        .iter()
        .filter(|(_, secret)| *secret)
        .flat_map(|(t, _)| {
            t.as_bytes()
                .windows(4)
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>()
        });
    let spelled = written
        .iter()
        .flat_map(|w| {
            w.as_bytes()
                .windows(4)
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>()
        })
        .filter(|p| !elsewhere.contains(&p[..]));
    decoded.chain(spelled).collect()
}

/// The first forbidden piece in `haystack`.
fn piece_in(haystack: &[u8], pieces: &BTreeSet<Vec<u8>>) -> Option<String> {
    haystack
        .windows(4)
        .find(|w| pieces.contains(*w))
        .map(|w| String::from_utf8_lossy(w).into_owned())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn no_piece_of_a_secret_cut_at_capture_survives_any_export(
        credential in credential(),
        spelling in prop_oneof![
            Just(Spelling::Html),
            Just(Spelling::HtmlDecimal),
            Just(Spelling::HtmlHex),
            Just(Spelling::Form),
            Just(Spelling::FormPercent),
            Just(Spelling::JsonEscape),
        ],
        filler in 0_usize..200,
        cut in prop_oneof![Just(Cut::Truncated), Just(Cut::Interrupted), Just(Cut::Read)],
    ) {
        let (full, content_type, at, end, written) = page(spelling, filler, &credential);
        let pieces = forbidden(&full, &credential, &written);
        // Whole, the cut rule does not touch the body; written as it is,
        // the redactor masks the secret.
        let (whole, bodies) = flow(&full, full.len(), None, content_type);
        for (name, bytes) in exports(&whole, &bodies) {
            prop_assert!(!contains(&bytes, WITHHELD_NOT_WHOLE), "a whole body is untouched: {name}");
            if matches!(spelling, Spelling::Html | Spelling::Form) {
                prop_assert!(piece_in(&bytes, &pieces).is_none(), "whole {name}");
            }
        }
        // Cut at every offset from the start of the credential to just past
        // its end.
        for stored in at..=(end + 2).min(full.len()) {
            let (flow, bodies) = flow(&full, stored, Some(cut), content_type);
            for (name, bytes) in exports(&flow, &bodies) {
                if let Some(piece) = piece_in(&bytes, &pieces) {
                    prop_assert!(
                        false,
                        "{name}: {piece:?} of the secret survives a cut at {stored} \
                         ({spelling:?}, {cut:?}): {}",
                        String::from_utf8_lossy(&bytes)
                    );
                }
            }
        }
    }
}

/// Review cr-2teoo3, th-z7sxo3: the marker blames no cause, and the note
/// names the real one; a read-limit cut is not called a capture cut.
#[test]
fn the_note_names_why_the_body_is_not_whole() {
    let (full, content_type, _, _, _) = page(
        Spelling::Html,
        40,
        &vec![("AKIAQXZJVKQXZJVKQXZJ".to_owned(), true)],
    );
    let cases = [
        (Cut::Truncated, "it was cut at the capture cap"),
        (Cut::Interrupted, "it ended early when captured"),
        (Cut::Read, "the export's read limit cut it"),
    ];
    for (cut, why) in cases {
        let (flow, bodies) = flow(&full, full.len() - 30, Some(cut), content_type);
        let (_, response) = msg::exchange(&flow, &bodies, View::Upstream);
        let mut response = response.expect("a response");
        Redactor::standard().message(&mut response);
        let body = response
            .body
            .as_ref()
            .and_then(|b| b.bytes.clone())
            .expect("bytes");
        assert!(body.ends_with(WITHHELD_NOT_WHOLE), "{cut:?}");
        let note = format!("the response body is not whole: {why};");
        assert!(
            response.notes.iter().any(|n| n.starts_with(&note)),
            "{cut:?}: {:?}",
            response.notes
        );
        assert!(!response.notes.iter().any(|n| n.contains("capture")) || !matches!(cut, Cut::Read));
    }
}
