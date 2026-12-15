//! bn-1hvi: every case built from a known token and checked against an
//! independent verifier (ring), the controls, placing, the masked parts and
//! the oracle.

use ring::signature::{self, UnparsedPublicKey};
use serde_json::Value;

use super::*;
use crate::flow::{HttpVersion, RequestLine, Timing};
use crate::token::decode;
use crate::token::sign::hmac_matches;

const RSA_PKCS8: &str = include_str!("../../../tests/token_keys/rsa2048-pkcs8.pem");
const RSA_PUBLIC_PEM: &str = include_str!("../../../tests/token_keys/rsa2048-public.pem");
const P256: &str = include_str!("../../../tests/token_keys/p256-pkcs8.pem");
const SECRET: &str = "PUBLIC-TEST-hmac-secret-1hvi";

fn e(bytes: &[u8]) -> String {
    b64::encode(bytes, true, 1 << 20).expect("small")
}

fn d(text: &str) -> Vec<u8> {
    b64::decode(text, 1 << 20).expect("base64url").0
}

/// An HS256 token of [`SECRET`].
fn hs256() -> String {
    let made = sign::make(
        &format!(
            "{}.{}.{}",
            e(br#"{"alg":"HS256","typ":"JWT"}"#),
            e(br#"{"sub":"alice","role":"user","exp":4102444800}"#),
            e(b"x")
        ),
        &[],
        Some(Signing {
            alg: Some(Alg::Hs256),
            key: SECRET,
        }),
    )
    .expect("signed");
    made.text
}

/// An RS256 token of [`RSA_PKCS8`].
fn rs256() -> String {
    sign::make(
        &format!(
            "{}.{}.{}",
            e(br#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#),
            e(br#"{"sub":"alice","role":"user"}"#),
            e(b"x")
        ),
        &[],
        Some(Signing {
            alg: Some(Alg::Rs256),
            key: RSA_PKCS8,
        }),
    )
    .expect("signed")
    .text
}

fn split(token: &str) -> (&str, &str, &str) {
    segments(token).expect("three segments")
}

fn header(token: &str) -> serde_json::Map<String, Value> {
    decode(token).expect("decodes").header
}

fn names(cases: &[Case]) -> Vec<&'static str> {
    cases.iter().map(|c| c.info.name).collect()
}

fn find<'a>(cases: &'a [Case], name: &str) -> &'a Case {
    cases.iter().find(|c| c.info.name == name).expect(name)
}

#[test]
fn without_material_the_cases_that_need_none_are_built_and_the_rest_say_why() {
    let token = hs256();
    let (built, skipped) = cases(&token, &Material::default()).expect("cases");
    assert_eq!(
        names(&built),
        [
            "alg:none",
            "alg:None",
            "alg:NONE",
            "alg:nOnE",
            "signature-removed",
            "kid:traversal",
            "kid:empty"
        ]
    );
    let why: Vec<(&str, &str)> = skipped.iter().map(|s| (s.info.name, s.reason)).collect();
    assert_eq!(
        why,
        [
            ("key-confusion", skips::NEEDS_PUBLIC_KEY),
            ("key-confusion:newline", skips::NEEDS_PUBLIC_KEY),
            ("exp:expired", skips::NEEDS_KEY),
            ("jwk", skips::NEEDS_OWN_KEY),
            ("jku", skips::NEEDS_OWN_KEY),
            ("x5u", skips::NEEDS_OWN_KEY),
        ]
    );
    // Every case of the table is either built or skipped, in order.
    let all: Vec<&str> = CASES.iter().map(|c| c.name).collect();
    let mut seen: Vec<&str> = built
        .iter()
        .map(|c| c.info.name)
        .chain(skipped.iter().map(|s| s.info.name))
        .collect();
    seen.sort_by_key(|n| all.iter().position(|a| a == n));
    assert_eq!(seen, all);
}

#[test]
fn alg_none_and_the_removed_signature_keep_the_claims_and_carry_no_signature() {
    let token = hs256();
    let (_, claims, _) = split(&token);
    let (built, _) = cases(&token, &Material::default()).expect("cases");
    for (name, word) in [
        ("alg:none", "none"),
        ("alg:None", "None"),
        ("alg:NONE", "NONE"),
        ("alg:nOnE", "nOnE"),
    ] {
        let case = find(&built, name);
        let (_, c, s) = split(&case.token);
        assert_eq!(s, "", "{name}: no signature");
        assert_eq!(c, claims, "{name}: the claims' bytes are kept");
        assert_eq!(header(&case.token)["alg"], word, "{name}");
        assert_eq!(header(&case.token)["typ"], "JWT", "{name}");
    }
    let removed = find(&built, "signature-removed");
    let (h, _) = token.rsplit_once('.').expect("dots");
    assert_eq!(removed.token, format!("{h}."));
}

#[test]
fn kid_cases_are_hmac_signed_with_an_empty_secret() {
    let token = rs256();
    let (built, _) = cases(&token, &Material::default()).expect("cases");
    for (name, kid) in [("kid:traversal", KID_TRAVERSAL), ("kid:empty", "")] {
        let case = find(&built, name);
        let h = header(&case.token);
        assert_eq!(h["alg"], "HS256", "{name}");
        assert_eq!(h["kid"], kid, "{name}");
        let (input, sig) = case.token.rsplit_once('.').expect("dots");
        assert!(
            hmac_matches(Alg::Hs256, b"", input.as_bytes(), &d(sig)),
            "{name}"
        );
        assert!(!hmac_matches(Alg::Hs256, b"x", input.as_bytes(), &d(sig)));
    }
}

#[test]
fn key_confusion_signs_with_the_public_key_text_as_given_and_with_a_newline() {
    let token = rs256();
    let pem = RSA_PUBLIC_PEM.trim_end_matches('\n');
    let material = Material {
        public_key: Some(pem),
        ..Material::default()
    };
    let (built, skipped) = cases(&token, &material).expect("cases");
    assert!(
        skipped
            .iter()
            .all(|s| !s.info.name.starts_with("key-confusion"))
    );
    for (name, secret) in [
        ("key-confusion", pem.to_owned()),
        ("key-confusion:newline", format!("{pem}\n")),
    ] {
        let case = find(&built, name);
        assert_eq!(header(&case.token)["alg"], "HS256", "{name}");
        assert_eq!(header(&case.token)["kid"], "k1", "{name}: the rest kept");
        let (input, sig) = case.token.rsplit_once('.').expect("dots");
        assert!(
            hmac_matches(Alg::Hs256, secret.as_bytes(), input.as_bytes(), &d(sig)),
            "{name}"
        );
    }
    // A key text that already ends with a newline has one variant.
    let with_newline = Material {
        public_key: Some(RSA_PUBLIC_PEM),
        ..Material::default()
    };
    let (_, skipped) = cases(&token, &with_newline).expect("cases");
    assert!(
        skipped
            .iter()
            .any(|s| s.info.name == "key-confusion:newline" && s.reason == skips::SAME_AS_GIVEN)
    );
    // An HMAC token has no public key to confuse.
    let (_, skipped) = cases(&hs256(), &material).expect("cases");
    assert!(
        skipped
            .iter()
            .any(|s| s.info.name == "key-confusion" && s.reason == skips::NOT_ASYMMETRIC)
    );
}

#[test]
fn a_private_key_or_other_text_is_never_taken_as_the_public_key() {
    let token = rs256();
    for bad in [RSA_PKCS8, P256, "changeme", "-----BEGIN PUBLIC KEY-----"] {
        let material = Material {
            public_key: Some(bad),
            ..Material::default()
        };
        let e = cases(&token, &material).expect_err("refused");
        assert!(matches!(e, AttackError::PublicKey(_)), "{e}");
        assert!(!e.to_string().contains("MII"), "{e}");
    }
}

#[test]
fn the_expired_case_is_signed_with_the_tokens_own_key() {
    let token = hs256();
    let material = Material {
        key: Some(SECRET),
        ..Material::default()
    };
    let (built, _) = cases(&token, &material).expect("cases");
    let case = find(&built, "exp:expired");
    let jwt = decode(&case.token).expect("decodes");
    assert_eq!(jwt.exp(), Some(EXPIRED_AT));
    assert_eq!(jwt.payload["sub"], "alice");
    let (input, sig) = case.token.rsplit_once('.').expect("dots");
    assert!(hmac_matches(
        Alg::Hs256,
        SECRET.as_bytes(),
        input.as_bytes(),
        &d(sig)
    ));
    // A key that does not fit the alg is a refusal about --key.
    let wrong = Material {
        key: Some(RSA_PKCS8),
        ..Material::default()
    };
    let e = cases(&token, &wrong).expect_err("an RSA key for HS256");
    assert!(matches!(e, AttackError::Key(_)), "{e}");
    assert!(
        e.to_string().starts_with("--key does not fit the token ("),
        "{e}"
    );
}

/// The `jwk` case verifies with the key its own header holds, by ring.
#[test]
fn the_jwk_case_holds_the_public_half_of_the_own_key_and_verifies_with_it() {
    for (own, alg) in [(RSA_PKCS8, "RS256"), (P256, "ES256")] {
        let material = Material {
            own_key: Some(own),
            jku: Some("https://app.example.test/keys.json"),
            x5u: Some("https://app.example.test/cert.pem"),
            ..Material::default()
        };
        let (built, skipped) = cases(&hs256(), &material).expect("cases");
        assert!(
            skipped
                .iter()
                .all(|s| !matches!(s.info.name, "jwk" | "jku" | "x5u"))
        );
        let case = find(&built, "jwk");
        let h = header(&case.token);
        assert_eq!(h["alg"], alg);
        let jwk = &h["jwk"];
        assert!(jwk.get("d").is_none(), "no private part: {jwk}");
        let (input, sig) = case.token.rsplit_once('.').expect("dots");
        let sig = d(sig);
        if alg == "RS256" {
            assert_eq!(jwk["kty"], "RSA");
            let n = d(jwk["n"].as_str().expect("n"));
            let ex = d(jwk["e"].as_str().expect("e"));
            signature::RsaPublicKeyComponents { n: &n, e: &ex }
                .verify(
                    &signature::RSA_PKCS1_2048_8192_SHA256,
                    input.as_bytes(),
                    &sig,
                )
                .expect("verifies with the jwk");
        } else {
            assert_eq!(
                (jwk["kty"].as_str(), jwk["crv"].as_str()),
                (Some("EC"), Some("P-256"))
            );
            let mut point = vec![4];
            point.extend(d(jwk["x"].as_str().expect("x")));
            point.extend(d(jwk["y"].as_str().expect("y")));
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &point)
                .verify(input.as_bytes(), &sig)
                .expect("verifies with the jwk");
        }
        for (name, url) in [
            ("jku", "https://app.example.test/keys.json"),
            ("x5u", "https://app.example.test/cert.pem"),
        ] {
            let case = find(&built, name);
            assert_eq!(header(&case.token)[name], url);
            assert_eq!(header(&case.token)["alg"], alg);
            assert_eq!(case.key_url.as_deref(), Some(url));
        }
        assert_eq!(find(&built, "jwk").key_url, None);
    }
    // An HMAC secret is not an own key: it has no public half.
    let material = Material {
        own_key: Some(SECRET),
        ..Material::default()
    };
    let e = cases(&hs256(), &material).expect_err("not a private key");
    assert!(matches!(e, AttackError::OwnKey(_)), "{e}");
    assert!(!e.to_string().contains(SECRET), "{e}");
}

#[test]
fn the_invalid_control_changes_every_signature_byte() {
    let token = hs256();
    let bad = invalid_control(&token).expect("control");
    let (head, claims, sig) = split(&token);
    let (bad_head, bad_claims, bad_sig) = split(&bad);
    assert_eq!((bad_head, bad_claims), (head, claims));
    let (was, now) = (d(sig), d(bad_sig));
    assert_eq!(was.len(), now.len());
    assert!(was.iter().zip(&now).all(|(x, y)| x != y));
    assert!(decode(&bad).is_ok());
    // A token with no signature gets one.
    let none = format!("{head}.{claims}.");
    let bad = invalid_control(&none).expect("control");
    assert_eq!(d(split(&bad).2).len(), MADE_UP_SIGNATURE);
}

fn request(target: &str, headers: &[(&str, &str)]) -> Request {
    let mut h = Headers::new();
    for (n, v) in headers {
        h.push(*n, *v);
    }
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers: h,
        body: None,
        trailers: None,
        raw_head: WireBytes::from("GET / HTTP/1.1\r\n\r\n"),
        anomalies: Vec::new(),
        timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    }
}

#[test]
fn a_token_is_placed_in_every_header_value_and_the_target_and_nowhere_else() {
    let old = "aaa.bbb.ccc";
    let req = request(
        &format!("/me?access_token={old}&x=1"),
        &[
            ("Host", "app.example.test"),
            ("Authorization", &format!("Bearer {old}")),
            ("Cookie", &format!("a=1; jwt={old}")),
            (old, "a name is not a value"),
        ],
    );
    let placed = place(&req, old, "new.tok.en");
    assert_eq!(placed.count, 3);
    let r = &placed.request;
    assert_eq!(
        r.headers.get(b"authorization"),
        Some(&b"Bearer new.tok.en"[..])
    );
    assert_eq!(r.headers.get(b"cookie"), Some(&b"a=1; jwt=new.tok.en"[..]));
    assert_eq!(
        r.headers.get(old.as_bytes()),
        Some(&b"a name is not a value"[..])
    );
    assert_eq!(
        r.line.as_ref().expect("line").target.as_bytes(),
        b"/me?access_token=new.tok.en&x=1"
    );
    assert!(r.raw_head.as_bytes().is_empty(), "written from the fields");
    // An encoded copy is not the token's text.
    let encoded = request("/me?t=aaa%2Ebbb%2Eccc", &[]);
    assert_eq!(place(&encoded, old, "n.e.w").count, 0);
    assert!(format!("{placed:?}").contains("<redacted>"));
}

#[test]
fn maskable_parts_cover_every_long_run_within_the_maskers_bounds() {
    let token = rs256();
    let parts = maskable(token.as_bytes());
    assert!(parts.len() > 1, "an RS256 token is past one literal");
    assert_eq!(parts.concat(), token.as_bytes(), "one run, cut in pieces");
    for p in &parts {
        assert!(
            (MIN_PART..=crate::redact::literal::MAX_LEN).contains(&p.len()),
            "{}",
            p.len()
        );
    }
    assert_eq!(unmaskable(token.as_bytes()), 0);
    // A PEM key: its lines are parts, the banner words and a short last
    // line are not.
    let pem = maskable(RSA_PKCS8.as_bytes());
    assert!(pem.iter().all(|p| p.len() >= MIN_PART));
    assert!(!pem.iter().any(|p| p.starts_with(b"-----BEGIN")));
    assert!(unmaskable(RSA_PKCS8.as_bytes()) > 0);
    // Short secrets and spaced ones are not maskable.
    assert_eq!(maskable(b"changeme"), Vec::<&[u8]>::new());
    assert_eq!(unmaskable(b"changeme"), 8);
    assert_eq!(
        maskable(b"a \"quoted\" secret of words"),
        Vec::<&[u8]>::new()
    );
    for len in [16, 17, 255, 256, 257, 300, 500, 1000] {
        let run = vec![b'a'; len];
        let parts = maskable(&run);
        assert_eq!(parts.concat(), run, "{len}");
        assert!(
            parts
                .iter()
                .all(|p| (MIN_PART..=crate::redact::literal::MAX_LEN).contains(&p.len())),
            "{len}"
        );
    }
}

#[test]
fn the_oracle_needs_every_condition_it_has() {
    let mut h = Headers::new();
    h.push("Content-Type", "application/json");
    h.push("X-User", "alice");
    let body = br#"{"sub":"alice"}"#;
    assert!(
        !Oracle::default().accepts(Some(200), &h, body),
        "no condition accepts nothing"
    );
    let status = Oracle {
        statuses: vec![200, 204],
        ..Oracle::default()
    };
    assert!(status.accepts(Some(200), &h, body));
    assert!(!status.accepts(Some(401), &h, body));
    assert!(!status.accepts(None, &h, body));
    let class = Oracle {
        class: Some(2),
        ..Oracle::default()
    };
    assert!(class.accepts(Some(204), &h, body));
    assert!(!class.accepts(Some(302), &h, body));
    let both = Oracle {
        statuses: vec![200],
        body: Some(b"\"sub\":\"alice\"".to_vec()),
        ..Oracle::default()
    };
    assert!(both.accepts(Some(200), &h, body));
    assert!(!both.accepts(Some(200), &h, b"{}"));
    assert!(!both.accepts(Some(500), &h, body));
    let header = Oracle {
        header: Some(("x-user".to_owned(), Some(b"ali".to_vec()))),
        ..Oracle::default()
    };
    assert!(header.accepts(Some(500), &h, b""));
    let present = Oracle {
        header: Some(("X-Admin".to_owned(), None)),
        ..Oracle::default()
    };
    assert!(!present.accepts(Some(200), &h, body));
    assert_eq!(
        both.describe(),
        "status 200, the body holds the 13-byte text given"
    );
}

#[test]
fn no_case_or_error_shows_a_token_or_a_key() {
    let token = hs256();
    let material = Material {
        key: Some(SECRET),
        own_key: Some(RSA_PKCS8),
        public_key: Some(RSA_PUBLIC_PEM),
        jku: Some("https://app.example.test/k"),
        x5u: None,
    };
    let (built, _) = cases(&token, &material).expect("cases");
    let shown = format!("{built:?} {material:?}");
    let (_, _, sig) = split(&token);
    for secret in [sig, SECRET, "MII"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    for c in &built {
        assert!(!shown.contains(&c.token));
    }
}

#[test]
fn the_non_token_control_is_base64url_of_the_tokens_length_and_no_jwt() {
    let token = hs256();
    let control = non_token_control(&token).expect("random bytes");
    assert_eq!(control.len(), token.len());
    assert!(!control.contains('.'));
    assert!(
        control
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert!(decode(&control).is_err(), "not a JWT");
    assert_ne!(non_token_control(&token), Some(control), "fresh each time");
    assert_eq!(
        non_token_of(&[0, 25, 26, 51, 52, 61, 62, 63, 64, 255]),
        "AZaz09-_A_"
    );
    // Always long enough for the masker.
    assert_eq!(non_token_control("short").map(|c| c.len()), Some(MIN_PART));
}

/// bn-1hvi review cr-1z5my4 (th-2czv8t): every key URL a header names is
/// read, escaped or not; one that cannot be read is named, never skipped.
#[test]
fn every_key_url_of_a_header_is_read_escaped_or_not() {
    let token = |header: &str| {
        format!(
            "{}.{}.{}",
            e(header.as_bytes()),
            e(br#"{"sub":"a"}"#),
            e(b"sig")
        )
    };
    let owned = |pairs: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
        pairs.iter().map(|(f, u)| (*f, (*u).to_owned())).collect()
    };
    assert_eq!(key_urls(&token(r#"{"alg":"RS256"}"#)), Ok(Vec::new()));
    assert_eq!(
        key_urls(&token(
            r#"{"alg":"RS256","x5u":"https://b.test/c.pem","jku":"https://a.test/k.json"}"#
        )),
        Ok(owned(&[
            ("jku", "https://a.test/k.json"),
            ("x5u", "https://b.test/c.pem")
        ]))
    );
    // Escaped names and values are what a verifier reads.
    assert_eq!(
        key_urls(&token(r#"{"alg":"RS256","jku":"https:\/\/a.test/k"}"#)),
        Ok(owned(&[("jku", "https://a.test/k")]))
    );
    assert_eq!(
        key_urls(&token(r#"{"x5u":"https://b.test/c"}"#)),
        Ok(owned(&[("x5u", "https://b.test/c")]))
    );
    // Not a string, or a header the strict reader refuses: not checkable.
    assert_eq!(
        key_urls(&token(r#"{"x5u":["https://b.test/c"]}"#)),
        Err("x5u")
    );
    assert_eq!(
        key_urls(&token(r#"{"jku":{"url":"https://b.test/c"}}"#)),
        Err("jku")
    );
    assert_eq!(
        key_urls(&token(
            r#"{"jku":"https://a.test/k","jku":"https://b.test/k"}"#
        )),
        Err("header")
    );
    assert_eq!(key_urls("not-json.e30.c2ln"), Err("header"));
    // A non-token names none.
    assert_eq!(key_urls(&non_token_of(&[7; 40])), Ok(Vec::new()));
}

/// bn-1hvi review cr-1z5my4 (th-2czv8t): a case keeps every key URL of the
/// token it does not overwrite, so each one must be checked.
#[test]
fn a_case_that_overwrites_one_key_url_keeps_the_other() {
    let (jku_out, x5u_out) = ("https://outside.test/k.json", "https://outside.test/c.pem");
    let inherited = sign::make(
        &format!(
            "{}.{}.{}",
            e(format!(r#"{{"alg":"RS256","x5u":"{x5u_out}","jku":"{jku_out}"}}"#).as_bytes()),
            e(br#"{"sub":"alice"}"#),
            e(b"x")
        ),
        &[],
        Some(Signing {
            alg: Some(Alg::Rs256),
            key: RSA_PKCS8,
        }),
    )
    .expect("signed")
    .text;
    let (jku_ours, x5u_ours) = (
        "https://app.example.test/keys.json",
        "https://app.example.test/cert.pem",
    );
    let material = Material {
        own_key: Some(P256),
        jku: Some(jku_ours),
        x5u: Some(x5u_ours),
        ..Material::default()
    };
    let (built, _) = cases(&inherited, &material).expect("built");
    let urls = |name: &str| key_urls(&find(&built, name).token).expect("readable");
    let pair = |j: &str, x: &str| vec![("jku", j.to_owned()), ("x5u", x.to_owned())];
    assert_eq!(urls("jku"), pair(jku_ours, x5u_out));
    assert_eq!(urls("x5u"), pair(jku_out, x5u_ours));
    for case in &built {
        if !matches!(case.info.name, "jku" | "x5u") {
            assert_eq!(
                urls(case.info.name),
                pair(jku_out, x5u_out),
                "{}",
                case.info.name
            );
        }
    }
    assert_eq!(
        key_urls(&invalid_control(&inherited).expect("control")).expect("readable"),
        pair(jku_out, x5u_out)
    );
}

/// The masker holds a token's claims and signature on their own, so a copy
/// with its dots encoded is masked too; the shared header is not held.
#[test]
fn a_tokens_masks_are_its_text_claims_and_signature() {
    let token = hs256();
    let (_, claims, signature) = split(&token);
    assert_eq!(token_masks(&token), [token.as_str(), claims, signature]);
    let short = format!("{}.e30.{}", split(&token).0, signature);
    assert_eq!(token_masks(&short), [short.as_str(), signature]);
}
