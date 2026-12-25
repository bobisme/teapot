//! bn-2znx: signing against independent fixtures (OpenSSL signatures and
//! ring's verifier), edits, and every refusal.

use proptest::prelude::*;
use ring::signature::{self, UnparsedPublicKey};

use super::*;

const RSA_PKCS8: &str = include_str!("../../../tests/token_keys/rsa2048-pkcs8.pem");
const RSA_PKCS1: &str = include_str!("../../../tests/token_keys/rsa2048-pkcs1.pem");
const RSA_PUBLIC_PEM: &str = include_str!("../../../tests/token_keys/rsa2048-public.pem");
const RSA_PUBLIC_DER: &[u8] = include_bytes!("../../../tests/token_keys/rsa2048-public-pkcs1.der");
const RSA_1024: &str = include_str!("../../../tests/token_keys/rsa1024-pkcs8.pem");
const P256: &str = include_str!("../../../tests/token_keys/p256-pkcs8.pem");
const P256_SEC1: &str = include_str!("../../../tests/token_keys/p256-sec1.pem");
const P256_SPKI: &[u8] = include_bytes!("../../../tests/token_keys/p256-public-spki.der");
const P384: &str = include_str!("../../../tests/token_keys/p384-pkcs8.pem");
const P384_SPKI: &[u8] = include_bytes!("../../../tests/token_keys/p384-public-spki.der");
const OPENSSL_SIGNED: &str = include_str!("../../../tests/token_keys/openssl-signed.txt");
const KEY_MATERIAL: &str = include_str!("../../../tests/token_keys/key-material.txt");
const SECRET: &str = "PUBLIC-TEST-hmac-secret-2znx";

fn e(bytes: &[u8]) -> String {
    b64::encode(bytes, true, 1 << 20).expect("small")
}

fn d(text: &str) -> Vec<u8> {
    b64::decode(text, 1 << 20).expect("base64url").0
}

fn token(header: &str, claims: &str) -> String {
    format!(
        "{}.{}.{}",
        e(header.as_bytes()),
        e(claims.as_bytes()),
        e(b"old")
    )
}

fn key(alg: &str, text: &str) -> Key {
    Key::new(Alg::parse(alg).expect("alg"), text).expect("key")
}

fn with<'a>(alg: &str, text: &'a str) -> Option<Signing<'a>> {
    Some(Signing {
        alg: Some(Alg::parse(alg).expect("alg")),
        key: text,
    })
}

fn key_error(alg: &str, text: &str) -> KeyError {
    Key::new(Alg::parse(alg).expect("alg"), text).expect_err("refused")
}

/// The signing input and the signature of a token.
fn split(text: &str) -> (&str, Vec<u8>) {
    let (input, sig) = text.rsplit_once('.').expect("dots");
    (input, d(sig))
}

/// The public point of an EC `SubjectPublicKeyInfo`: its last 1 + 2n bytes.
fn point(spki: &[u8], n: usize) -> &[u8] {
    &spki[spki.len() - (1 + 2 * n)..]
}

/// Every OpenSSL-signed token, signed again here from its unsigned form,
/// is the same text: RS* and HS* are deterministic, so this checks the
/// bytes against an independent implementation. Both RSA key encodings.
#[test]
fn signatures_match_openssl_byte_for_byte() {
    let mut seen = 0;
    for line in OPENSSL_SIGNED.lines() {
        let (alg, want) = line.split_once(' ').expect("ALG TOKEN");
        let (input, _) = want.rsplit_once('.').expect("dots");
        let unsigned = format!("{input}.{}", e(b"not the signature"));
        let keys: Vec<&str> = if alg.starts_with("HS") {
            vec![SECRET]
        } else {
            vec![RSA_PKCS8, RSA_PKCS1]
        };
        for k in keys {
            let made = make(&unsigned, &[], with(alg, k)).expect("signed");
            assert_eq!(made.text, want, "{alg}");
            assert!(!made.header_changed && !made.claims_changed && !made.alg_set);
            assert_eq!(made.signed.map(Alg::name), Some(alg));
        }
        seen += 1;
    }
    assert_eq!(seen, 6);
}

/// PS* and ES* are randomised: ring's verifier, with the public key OpenSSL
/// wrote, accepts what was signed, and refuses it once a claim changes.
#[test]
fn randomised_signatures_verify_with_the_public_key() {
    let cases: [(&str, &str, &dyn signature::VerificationAlgorithm, &[u8]); 5] = [
        (
            "PS256",
            RSA_PKCS8,
            &signature::RSA_PSS_2048_8192_SHA256,
            RSA_PUBLIC_DER,
        ),
        (
            "PS384",
            RSA_PKCS1,
            &signature::RSA_PSS_2048_8192_SHA384,
            RSA_PUBLIC_DER,
        ),
        (
            "PS512",
            RSA_PKCS8,
            &signature::RSA_PSS_2048_8192_SHA512,
            RSA_PUBLIC_DER,
        ),
        (
            "ES256",
            P256,
            &signature::ECDSA_P256_SHA256_FIXED,
            point(P256_SPKI, 32),
        ),
        (
            "ES384",
            P384,
            &signature::ECDSA_P384_SHA384_FIXED,
            point(P384_SPKI, 48),
        ),
    ];
    for (alg, k, verify, public) in cases {
        let t = token(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"alice"}"#);
        let made = make(&t, &[], with(alg, k)).expect("signed");
        assert!(made.alg_set && made.header_changed && !made.claims_changed);
        assert_eq!(made.token.alg(), Some(alg));
        assert_eq!(made.token.typ(), Some("JWT"));
        let (input, sig) = split(&made.text);
        let public = UnparsedPublicKey::new(verify, public);
        public.verify(input.as_bytes(), &sig).expect(alg);
        let other = input.replace(&e(br#"{"sub":"alice"}"#), &e(br#"{"sub":"mallory"}"#));
        assert!(public.verify(other.as_bytes(), &sig).is_err(), "{alg}");
        // A fixed-size ECDSA signature (r || s), as JWS needs.
        if alg == "ES256" {
            assert_eq!(sig.len(), 64);
        }
    }
    // RS256 too, through ring's verifier.
    let made = make(
        &token(r#"{"alg":"RS256"}"#, "{}"),
        &[],
        with("RS256", RSA_PKCS8),
    )
    .expect("signed");
    let (input, sig) = split(&made.text);
    UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, RSA_PUBLIC_DER)
        .verify(input.as_bytes(), &sig)
        .expect("RS256");
}

#[test]
fn the_hmac_check_crack_reuses() {
    let made = make(
        &token(r#"{"alg":"HS384"}"#, r#"{"a":1}"#),
        &[],
        with("HS384", SECRET),
    )
    .expect("signed");
    let (input, sig) = split(&made.text);
    assert!(hmac_matches(
        Alg::Hs384,
        SECRET.as_bytes(),
        input.as_bytes(),
        &sig
    ));
    assert!(!hmac_matches(Alg::Hs384, b"wrong", input.as_bytes(), &sig));
    assert!(!hmac_matches(
        Alg::Hs256,
        SECRET.as_bytes(),
        input.as_bytes(),
        &sig
    ));
    assert!(!hmac_matches(
        Alg::Rs256,
        SECRET.as_bytes(),
        input.as_bytes(),
        &sig
    ));
}

/// Nested edits keep everything else: the header segment byte for byte,
/// the order of claims, the text of numbers, and the old signature.
#[test]
fn edits_change_only_what_they_name() {
    let header = r#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#;
    let claims = r#"{"sub":"alice","user":{"role":"user","id":12345678901234567890123},"scope":["read"],"exp":1.0e9,"gone":true}"#;
    let t = token(header, claims);
    let changes = [
        Change::set(Target::Claims, r#"/user/role="admin""#, 1).expect("set"),
        Change::set(Target::Claims, r#"/scope/-="write""#, 2).expect("set"),
        Change::Unset {
            target: Target::Claims,
            path: "/gone",
        },
        Change::set(Target::Claims, r#"/new={"a":[1,{"b":null}]}"#, 4).expect("set"),
    ];
    let made = make(&t, &changes, None).expect("edited");
    let parts: Vec<&str> = made.text.split('.').collect();
    assert_eq!(parts[0], e(header.as_bytes()), "header untouched");
    assert_eq!(parts[2], e(b"old"), "the old signature is kept");
    assert_eq!(
        String::from_utf8(d(parts[1])).expect("utf-8"),
        r#"{"sub":"alice","user":{"role":"admin","id":12345678901234567890123},"scope":["read","write"],"exp":1.0e9,"new":{"a":[1,{"b":null}]}}"#
    );
    assert!(made.signed.is_none() && made.claims_changed && !made.header_changed);

    // A header edit, then signing: alg is the key's.
    let made = make(
        &t,
        &[Change::set(Target::Header, r#"/kid="other""#, 1).expect("set")],
        with("HS512", SECRET),
    )
    .expect("signed");
    assert_eq!(made.token.alg(), Some("HS512"));
    assert_eq!(made.token.header["kid"], "other");
    assert_eq!(made.token.header["typ"], "JWT");
    let (input, sig) = split(&made.text);
    assert!(hmac_matches(
        Alg::Hs512,
        SECRET.as_bytes(),
        input.as_bytes(),
        &sig
    ));
    // Setting alg to the signing algorithm is no conflict.
    make(
        &t,
        &[Change::set(Target::Header, r#"/alg="HS512""#, 1).expect("set")],
        with("HS512", SECRET),
    )
    .expect("the same alg");
}

#[test]
fn alg_none_unsupported_unknown_and_conflicting_algs_are_refused() {
    assert_eq!(Alg::parse("none"), Err(AlgError::None));
    assert_eq!(
        Alg::parse("ES512"),
        Err(AlgError::Unsupported { name: "ES512" })
    );
    assert_eq!(
        Alg::parse("EdDSA"),
        Err(AlgError::Unsupported { name: "EdDSA" })
    );
    let marker = "TESTMARKER2znxalg";
    let unknown = Alg::parse(marker).expect_err("unknown");
    assert_eq!(unknown, AlgError::Unknown);
    assert!(!unknown.to_string().contains(marker));
    assert_eq!(Alg::parse("hs256"), Err(AlgError::Unknown), "case matters");

    let t = token(r#"{"alg":"HS256"}"#, "{}");
    for change in [
        Change::set(Target::Header, r#"/alg="RS256""#, 1).expect("set"),
        Change::set(Target::Header, r#"/alg="none""#, 1).expect("set"),
        Change::Unset {
            target: Target::Header,
            path: "/alg",
        },
    ] {
        let got = make(&t, &[change], with("HS384", SECRET)).expect_err("conflict");
        assert_eq!(got, MakeError::Alg(AlgError::Conflict { alg: "HS384" }));
    }
}

/// Every key that does not fit its algorithm, or does not read, is
/// refused with its own error, and no error holds a byte of the key.
#[test]
fn keys_must_fit_the_algorithm_and_read_strictly() {
    let body_line = RSA_PKCS8.lines().nth(5).expect("a body line");
    let p256_line = P256.lines().nth(1).expect("a body line");
    let cases: Vec<(&str, String, KeyError, bool)> = vec![
        ("RS256", SECRET.to_owned(), KeyError::NotPem { alg: Alg::Rs256 }, true),
        ("ES256", SECRET.to_owned(), KeyError::NotPem { alg: Alg::Es256 }, true),
        ("HS256", RSA_PKCS8.to_owned(), KeyError::KeyForHmac { alg: "HS256" }, true),
        ("HS256", RSA_PUBLIC_PEM.to_owned(), KeyError::KeyForHmac { alg: "HS256" }, true),
        ("HS256", r#"{"kty":"oct","k":"c2VjcmV0"}"#.to_owned(), KeyError::KeyForHmac { alg: "HS256" }, true),
        ("RS256", RSA_PUBLIC_PEM.to_owned(), KeyError::Public { alg: Alg::Rs256 }, true),
        ("ES256", RSA_PKCS8.to_owned(), KeyError::Rejected { alg: Alg::Es256, why: "WrongAlgorithm" }, true),
        ("ES256", RSA_PKCS1.to_owned(), KeyError::Mismatch { alg: Alg::Es256 }, true),
        ("RS256", P256.to_owned(), KeyError::Rejected { alg: Alg::Rs256, why: "WrongAlgorithm" }, true),
        ("ES384", P256.to_owned(), KeyError::Rejected { alg: Alg::Es384, why: "WrongAlgorithm" }, true),
        ("RS256", P256_SEC1.to_owned(), KeyError::Mismatch { alg: Alg::Rs256 }, true),
        ("ES256", P256_SEC1.to_owned(), KeyError::Sec1, false),
        ("RS256", RSA_1024.to_owned(), KeyError::Rejected { alg: Alg::Rs256, why: "TooSmall" }, false),
        ("RS256", format!("{RSA_PKCS8}\n{RSA_PKCS8}"), KeyError::Blocks { count: 2 }, false),
        ("RS256", RSA_PKCS8.replace("-----END PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"), KeyError::BadPem { reason: "it does not end with the END line of its label" }, false),
        ("RS256", RSA_PKCS8.replace(body_line, &format!("{body_line}!")), KeyError::BadPem { reason: "the body is not base64" }, false),
        ("RS256", RSA_PKCS8.replace(body_line, ""), KeyError::Rejected { alg: Alg::Rs256, why: "InvalidEncoding" }, false),
        ("ES256", P256.replace(p256_line, "AAAA"), KeyError::Rejected { alg: Alg::Es256, why: "InvalidEncoding" }, false),
        ("RS256", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----".to_owned(), KeyError::Encrypted, false),
        ("RS256", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----".to_owned(), KeyError::Encrypted, false),
        ("RS256", "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----".to_owned(), KeyError::NotAKey { alg: Alg::Rs256 }, false),
        ("RS256", "-----BEGIN PRIVATE KEY".to_owned(), KeyError::BadPem { reason: "the BEGIN line does not end with five dashes" }, false),
        ("HS256", String::new(), KeyError::Empty, false),
        ("HS256", "a".repeat(MAX_KEY_TEXT + 1), KeyError::TooLarge, false),
    ];
    for (alg, text, want, mismatch) in cases {
        let got = key_error(alg, &text);
        assert_eq!(got, want, "{alg}");
        assert_eq!(got.is_mismatch(), mismatch, "{alg}: {got}");
        let said = got.to_string();
        assert!(!said.contains("-----"), "a banner would be masked: {said}");
        for secret in [SECRET, body_line, p256_line] {
            assert!(!said.contains(secret), "{said}");
        }
    }
    // Surrounding white space and CRLF line ends are fine.
    key(
        "RS256",
        &format!("\n  {}\n\n", RSA_PKCS8.replace('\n', "\r\n")),
    );
    // An HMAC secret is its bytes as given, spaces too.
    let spaced = make(
        &token(r#"{"alg":"HS256"}"#, "{}"),
        &[],
        with("HS256", " s "),
    )
    .expect("signed");
    let (input, sig) = split(&spaced.text);
    assert!(hmac_matches(Alg::Hs256, b" s ", input.as_bytes(), &sig));
    assert_eq!(
        format!("{:?}", key("HS256", SECRET)),
        "Key(HS256, <redacted>)"
    );
    assert_eq!(
        key("RS256", RSA_PKCS1).describe(0),
        "an RSA key of 2048 bits"
    );
    assert_eq!(key("ES384", P384).describe(0), "a P-384 EC key");
}

#[test]
fn bad_edits_and_oversized_results_are_refused_without_echo() {
    let marker = "TESTMARKER2znxvalue";
    let t = token(
        r#"{"alg":"HS256"}"#,
        &format!(r#"{{"sub":"{marker}","user":{{"role":"x"}}}}"#),
    );
    let set = |text: &'static str| Change::set(Target::Claims, text, 1).expect("set");
    let cases: Vec<(Vec<Change<'_>>, MakeError)> = vec![
        (
            vec![set("user/role=1")],
            MakeError::Edit(EditError::Path {
                number: 1,
                target: Target::Claims,
                path: "user/role".to_owned(),
                error: PathError::NoSlash,
            }),
        ),
        (
            vec![set("/nope/role=1")],
            MakeError::Edit(EditError::Path {
                number: 1,
                target: Target::Claims,
                path: "/nope/role".to_owned(),
                error: PathError::Missing { at: 1 },
            }),
        ),
        (
            vec![set("/sub/deeper=1")],
            MakeError::Edit(EditError::Path {
                number: 1,
                target: Target::Claims,
                path: "/sub/deeper".to_owned(),
                error: PathError::NotContainer { at: 2 },
            }),
        ),
        (
            vec![set("/role=admin")],
            MakeError::Edit(EditError::Value {
                number: 1,
                error: JsonError::NotJson,
            }),
        ),
        (
            vec![set(r#"/x={"a":1,"a":2}"#)],
            MakeError::Edit(EditError::Value {
                number: 1,
                error: JsonError::Duplicate,
            }),
        ),
        (
            vec![Change::Unset {
                target: Target::Claims,
                path: "/absent",
            }],
            MakeError::Edit(EditError::Path {
                number: 1,
                target: Target::Claims,
                path: "/absent".to_owned(),
                error: PathError::Missing { at: 1 },
            }),
        ),
    ];
    for (changes, want) in cases {
        let got = make(&t, &changes, None).expect_err("refused");
        assert_eq!(got, want);
        assert!(!got.to_string().contains(marker), "{got}");
    }
    assert_eq!(
        Change::set(Target::Claims, "/novalue", 3),
        Err(EditError::NoValue { number: 3 })
    );
}

#[test]
fn too_many_changes_and_oversized_values_or_results_are_refused() {
    let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#);
    let set = |text: &'static str| Change::set(Target::Claims, text, 1).expect("set");
    // Too many changes.
    let many = vec![set("/a=1"); MAX_CHANGES + 1];
    assert_eq!(
        make(&t, &many, None),
        Err(MakeError::Edit(EditError::TooMany {
            count: MAX_CHANGES + 1
        }))
    );
    // One value past the segment cap is refused before it is read.
    let big = format!("/big=\"{}\"", "x".repeat(MAX_SEGMENT));
    assert_eq!(
        make(
            &t,
            &[Change::set(Target::Claims, &big, 1).expect("set")],
            None
        ),
        Err(MakeError::Edit(EditError::ValuesTooLarge))
    );
    // Values that fit alone but not together, charged as each is read.
    let half = format!("/h=\"{}\"", "x".repeat(MAX_SEGMENT / 2));
    let halves = vec![Change::set(Target::Claims, &half, 1).expect("set"); 3];
    assert_eq!(
        make(&t, &halves, None),
        Err(MakeError::Edit(EditError::ValuesTooLarge))
    );
    // A result past the segment cap, from values under it: each set copies
    // a value already in the tree's place, so the claims grow.
    let fits = format!("/a=\"{}\"", "y".repeat(MAX_SEGMENT - 40));
    let near = token(
        r#"{"alg":"HS256"}"#,
        &format!(r#"{{"b":"{}"}}"#, "z".repeat(100)),
    );
    assert_eq!(
        make(
            &near,
            &[Change::set(Target::Claims, &fits, 1).expect("set")],
            None
        ),
        Err(MakeError::TooLarge {
            what: "claims",
            max: MAX_SEGMENT
        })
    );
}

#[test]
fn a_token_with_duplicate_keys_is_neither_edited_nor_signed() {
    for (header, claims, part) in [
        (r#"{"alg":"HS256","alg":"none"}"#, "{}", Part::Header),
        (
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"a","x":{"r":1,"r":2}}"#,
            Part::Payload,
        ),
    ] {
        let t = token(header, claims);
        let want = MakeError::Json {
            part,
            error: JsonError::Duplicate,
        };
        assert_eq!(make(&t, &[], with("HS256", SECRET)), Err(want.clone()));
        // Before the token's own alg is read (serde_json would take the
        // last of two).
        let own = Some(Signing {
            alg: None,
            key: SECRET,
        });
        assert_eq!(make(&t, &[], own), Err(want.clone()));
        assert_eq!(
            make(
                &t,
                &[Change::set(Target::Claims, "/z=1", 1).expect("set")],
                None
            ),
            Err(want)
        );
    }
    // Not a token at all.
    assert_eq!(
        make("abc", &[], None),
        Err(MakeError::Token(TokenError::Segments { found: 1 }))
    );
}

proptest! {
    #[test]
    fn edits_never_panic(
        path in "(/[a-z0-9~\\-]{0,3}){0,4}",
        value in prop_oneof![Just("1".to_owned()), Just("\"s\"".to_owned()), Just("{}".to_owned()), ".{0,8}"],
        header in any::<bool>(),
    ) {
        let t = token(r#"{"alg":"HS256"}"#, r#"{"a":{"b":[1,2]},"c":"d"}"#);
        let target = if header { Target::Header } else { Target::Claims };
        let text = format!("{path}={value}");
        let change = Change::set(target, &text, 1).expect("has =");
        let _ = make(&t, &[change], None);
        let _ = make(&t, &[Change::Unset { target, path: &path }], None);
    }
}

#[test]
fn without_a_chosen_alg_the_tokens_own_alg_signs() {
    let own = Some(Signing {
        alg: None,
        key: SECRET,
    });
    let made = make(&token(r#"{"alg":"HS384"}"#, "{}"), &[], own).expect("signed");
    assert_eq!(made.signed, Some(Alg::Hs384));
    assert!(!made.alg_set);
    assert_eq!(made.key.as_deref(), Some("an HMAC secret of 28 bytes"));
    let marker = "TESTMARKER2znxheader";
    for (header, want) in [
        ("{}".to_owned(), MakeError::Alg(AlgError::Missing)),
        (
            r#"{"alg":"none"}"#.to_owned(),
            MakeError::HeaderAlg(AlgError::None),
        ),
        (
            r#"{"alg":7}"#.to_owned(),
            MakeError::HeaderAlg(AlgError::Unknown),
        ),
        (
            format!(r#"{{"alg":"{marker}"}}"#),
            MakeError::HeaderAlg(AlgError::Unknown),
        ),
        (
            r#"{"alg":"ES512"}"#.to_owned(),
            MakeError::HeaderAlg(AlgError::Unsupported { name: "ES512" }),
        ),
    ] {
        let got = make(&token(&header, "{}"), &[], own).expect_err("refused");
        assert_eq!(got, want, "{header}");
        assert!(!got.to_string().contains(marker), "{got}");
    }
    // The own alg is read before the changes: a change to it disagrees.
    let change = Change::set(Target::Header, r#"/alg="HS512""#, 1).expect("set");
    assert_eq!(
        make(&token(r#"{"alg":"HS256"}"#, "{}"), &[change], own),
        Err(MakeError::Alg(AlgError::Conflict { alg: "HS256" }))
    );
}

/// The entries of `key-material.txt`, `(name, text)`.
fn key_material() -> Vec<(&'static str, &'static str)> {
    KEY_MATERIAL
        .split("\n=== ")
        .skip(1)
        .map(|entry| {
            let (name, text) = entry.split_once('\n').expect("a name line");
            (name, text.trim_end_matches('\n'))
        })
        .collect()
}

fn entry(name: &str) -> &'static str {
    key_material()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("no entry {name}"))
        .1
}

/// One DER TLV: its contents and what follows.
fn tlv(bytes: &[u8]) -> (&[u8], &[u8]) {
    let first = bytes[1];
    let (len, at) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        let len = bytes[2..2 + count]
            .iter()
            .fold(0, |n, &b| (n << 8) | usize::from(b));
        (len, 2 + count)
    };
    (&bytes[at..at + len], &bytes[at + len..])
}

/// An SSH wire string (RFC 4251): a 4-byte length, then the bytes.
fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("small").to_be_bytes());
    out.extend_from_slice(bytes);
}

fn ssh_blob(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        ssh_string(&mut out, part);
    }
    out
}

fn standard(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn url_no_pad(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn pem_der(pem: &str) -> Vec<u8> {
    use base64::Engine as _;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("PEM body")
}

/// The fixture's OpenSSH and base64 entries are the repository's public
/// test keys converted here, from their DER, by RFC 4253 and RFC 4648.
#[test]
fn the_key_material_fixture_is_the_test_keys_converted() {
    let (pkcs1, _) = tlv(RSA_PUBLIC_DER);
    let (n, rest) = tlv(pkcs1);
    let (e, _) = tlv(rest);
    let rsa = ssh_blob(&[b"ssh-rsa", e, n]);
    assert_eq!(
        entry("openssh-rsa"),
        format!("ssh-rsa {} test@token-keys", standard(&rsa))
    );
    assert_eq!(entry("ssh-blob-base64"), standard(&rsa));
    let p256 = ssh_blob(&[b"ecdsa-sha2-nistp256", b"nistp256", point(P256_SPKI, 32)]);
    assert_eq!(
        entry("openssh-ecdsa-p256"),
        format!("ecdsa-sha2-nistp256 {} test@token-keys", standard(&p256))
    );
    let p384 = ssh_blob(&[b"ecdsa-sha2-nistp384", b"nistp384", point(P384_SPKI, 48)]);
    assert_eq!(
        entry("openssh-ecdsa-p384"),
        format!("ecdsa-sha2-nistp384 {}", standard(&p384))
    );
    let ed_spki = pem_der(entry("base64-spki-ed25519"));
    let ed = ssh_blob(&[b"ssh-ed25519", &ed_spki[ed_spki.len() - 32..]]);
    assert_eq!(
        entry("openssh-ed25519"),
        format!("ssh-ed25519 {} test@token-keys", standard(&ed))
    );
    let rsa_spki = pem_der(RSA_PUBLIC_PEM);
    assert_eq!(entry("base64-spki-rsa"), standard(&rsa_spki));
    assert_eq!(entry("base64-pkcs1-rsa"), standard(RSA_PUBLIC_DER));
    assert_eq!(entry("base64url-pkcs1-rsa"), url_no_pad(RSA_PUBLIC_DER));
    assert_eq!(entry("base64-spki-p256"), standard(P256_SPKI));
    assert_eq!(entry("base64url-spki-p384"), url_no_pad(P384_SPKI));
    assert_eq!(key_material().len(), 32);
}

/// No key, public or private, in any encoding of the fixture, raw or
/// after a byte order mark, a preamble or CRLF line ends, is ever an HMAC
/// secret, for any HMAC algorithm: `key-mismatch`, with no byte of it.
#[test]
fn key_material_in_any_encoding_is_never_an_hmac_secret() {
    let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"alice"}"#);
    let mut texts: Vec<(String, String)> = Vec::new();
    for (name, text) in key_material() {
        texts.push((name.to_owned(), text.to_owned()));
        texts.push((format!("{name} after a BOM"), format!("\u{feff}{text}")));
        texts.push((format!("{name} after a preamble"), format!("key:\n{text}")));
        texts.push((
            format!("{name} with CRLF and white space"),
            format!("\r\n  {}  \r\n", text.replace('\n', "\r\n")),
        ));
    }
    for pem in [RSA_PKCS8, RSA_PKCS1, RSA_PUBLIC_PEM, P256, P256_SEC1, P384] {
        texts.push(("PEM".to_owned(), pem.to_owned()));
        texts.push(("PEM after a BOM".to_owned(), format!("\u{feff}{pem}")));
        texts.push(("PEM after a preamble".to_owned(), format!("Key:\n{pem}")));
    }
    // DER that is UTF-8 text, as `--key` gives it.
    texts.push(("DER text".to_owned(), "0\u{3}\u{2}\u{1}\u{5}".to_owned()));
    for (name, text) in &texts {
        for alg in ["HS256", "HS384", "HS512"] {
            let got = key_error(alg, text);
            assert_eq!(got, KeyError::KeyForHmac { alg }, "{name}, {alg}");
            assert!(got.is_mismatch());
            let said = got.to_string();
            assert!(!said.contains("-----") && !said.contains("AAAA"), "{said}");
            let made = make(&t, &[], with(alg, text)).expect_err("refused");
            assert_eq!(made, MakeError::Key(KeyError::KeyForHmac { alg }), "{name}");
        }
    }
    // Raw DER, which `--key` cannot carry (not UTF-8), is key material too.
    for der in [RSA_PUBLIC_DER, P256_SPKI, P384_SPKI, &pem_der(RSA_PKCS8)] {
        assert!(looks_like_key_material(der));
        assert!(looks_like_key_material(&[der, b"\n"].concat()));
        assert!(looks_like_key_material(&[b"\xEF\xBB\xBF", der].concat()));
    }
    // An SSH blob, raw.
    assert!(looks_like_key_material(&ssh_blob(&[
        b"ssh-ed25519",
        &[7; 32]
    ])));
}

/// th-3jgvxw round 2: a JWK is caught by text, not by a parse, wherever
/// its brace is, in linear time.
#[test]
fn a_jwk_is_caught_wherever_its_brace_sits() {
    let jwk = entry("jwk-rsa");
    // The reviewer's reproducer: an earlier brace that is not JSON.
    let reproducer = format!("note {{bad}}\n{jwk}");
    assert_eq!(reproducer, entry("jwk-after-a-bad-brace"));
    let braces = format!("{}{jwk}", "{".repeat(10_000));
    for text in [reproducer.as_str(), braces.as_str()] {
        for alg in ["HS256", "HS384", "HS512"] {
            assert_eq!(key_error(alg, text), KeyError::KeyForHmac { alg });
        }
    }
    // Linear: 10 000 braces, and a whole key's worth of them.
    let all = "{".repeat(MAX_KEY_TEXT);
    assert!(looks_like_key_material(braces.as_bytes()));
    assert!(!looks_like_key_material(all.as_bytes()));
    // Sixteen times the braces: 16 times the work, not 256 times.
    let few = &all.as_bytes()[..MAX_KEY_TEXT / 16];
    crate::cpu_work::assert_at_most(
        64,
        || looks_like_key_material(few),
        || looks_like_key_material(all.as_bytes()),
    );
}

/// A secret that is not a key still signs, whatever it looks like.
#[test]
fn a_secret_that_only_looks_odd_still_signs() {
    let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"alice"}"#);
    let secrets = [
        SECRET,
        "hunter2",
        "c2VjcmV0",
        &standard(b"PUBLIC-TEST-hmac-secret-2znx-32b"),
        &url_no_pad(b"PUBLIC-TEST-hmac-secret-2znx-32b"),
        "6b7e1d0c4a9f2e3b8c5d7a1f0e9b2c4d6a8f1e3b5c7d9a0f2e4b6c8d0a1f3e5b",
        "{not json",
        r#"{"a":"b"}"#,
        "p@ss{word}2024",
        r#"["an","array"]"#,
        "\\u0041 without a brace",
        "my ssh-rsa key is elsewhere",
        "ssh",
        "-----",
        "0",
        " s ",
    ];
    for secret in secrets {
        assert!(!looks_like_key_material(secret.as_bytes()), "{secret}");
        for alg in ["HS256", "HS384", "HS512"] {
            let made = make(&t, &[], with(alg, secret)).expect("signed");
            assert_eq!(made.signed, Alg::parse(alg).ok());
        }
    }
}

/// Whether a token changed is decided by its bytes: changes that leave
/// the header and claims as they were leave the token as it was.
#[test]
fn a_no_op_edit_leaves_the_token_byte_for_byte() {
    let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"alice"}"#);
    let header = |text| Change::set(Target::Header, text, 1).expect("set");
    let claims = |text| Change::set(Target::Claims, text, 1).expect("set");
    let no_ops: Vec<Vec<Change<'_>>> = vec![
        vec![header(r#"/alg="HS256""#)],
        vec![claims(r#"/sub="alice""#)],
        vec![
            claims("/x=1"),
            Change::Unset {
                target: Target::Claims,
                path: "/x",
            },
        ],
    ];
    for changes in no_ops {
        let made = make(&t, &changes, None).expect("made");
        assert_eq!(made.text, t, "{changes:?}");
        assert!(!made.header_changed && !made.claims_changed, "{changes:?}");
    }
    let made = make(&t, &[claims(r#"/sub="bob""#)], None).expect("made");
    assert!(!made.header_changed && made.claims_changed);
    let made = make(&t, &[header(r#"/typ="JWT""#)], None).expect("made");
    assert!(made.header_changed && !made.claims_changed);
}

/// `crit`, or `b64` other than `true`, in the token given or after the
/// edits: refused before any key is read, never signed or misread.
#[test]
fn a_header_with_crit_or_b64_is_refused() {
    // The review's reproducer: b64 false, crit ["b64"].
    let unencoded = "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19.e30.c2ln";
    let given = [
        unencoded.to_owned(),
        token(r#"{"alg":"HS256","crit":["exp"],"exp":1}"#, "{}"),
        token(r#"{"alg":"HS256","crit":[]}"#, "{}"),
        token(r#"{"alg":"HS256","b64":false}"#, "{}"),
        token(r#"{"alg":"HS256","b64":"false"}"#, "{}"),
        token(r#"{"alg":"HS256","b64":null}"#, "{}"),
    ];
    for t in &given {
        assert_eq!(make(t, &[], None), Err(MakeError::UnsupportedHeader));
        // Before the key: even a key that does not read is not reached.
        assert_eq!(
            make(t, &[], with("RS256", "not a key")),
            Err(MakeError::UnsupportedHeader)
        );
        assert_eq!(
            make(t, &[], with("HS256", SECRET)),
            Err(MakeError::UnsupportedHeader)
        );
    }
    let t = token(r#"{"alg":"HS256"}"#, "{}");
    let header = |text| Change::set(Target::Header, text, 1).expect("set");
    for change in [r#"/crit=["b64"]"#, "/b64=false", "/b64=0"] {
        assert_eq!(
            make(&t, &[header(change)], with("HS256", SECRET)),
            Err(MakeError::UnsupportedHeader),
            "{change}"
        );
        assert_eq!(
            make(&t, &[header(change)], None),
            Err(MakeError::UnsupportedHeader)
        );
    }
    // b64 true is the default, and claims named crit or b64 are claims.
    let ok = token(r#"{"alg":"HS256","b64":true}"#, r#"{"crit":1,"b64":false}"#);
    make(&ok, &[], with("HS256", SECRET)).expect("signed");
    let claims = Change::set(Target::Claims, "/crit=[1]", 1).expect("set");
    make(&t, &[claims], None).expect("a claim");
    let said = MakeError::UnsupportedHeader.to_string();
    assert!(said.contains("crit") && said.contains("b64"), "{said}");
}
