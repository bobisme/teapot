//! bn-2znx: process tests of `teapot token edit` and `teapot token sign`:
//! sign round trips checked by OpenSSL's bytes and ring's verifier, nested
//! edits, every refusal, `--output`, `--from` over flows written by the real
//! store writer, and one run over a live engine logging at `trace` that
//! plants markers in the key, the token and its claims and looks for them
//! in every surface (the instrumented log check, as bn-1645's).
//!
//! Local fixtures only: the keys under `crates/teapot-core/tests/token_keys`
//! are public test keys made with OpenSSL; tokens are made here.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use ring::signature::{self, UnparsedPublicKey};
use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout, teapot};
use crate::flows::{flow, spec, store_flows};
use crate::m6_5_token::{
    assert_not_stored, b64, error_json, import_tokens, ok_json, project_run, run_in, token,
};
use crate::m6_surface::Surface;

/// A token every example and real-output case can use.
const ALICE: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.c2lnbmF0dXJl";

pub const SURFACE: Surface = Surface {
    bone: "bn-2znx",
    commands: &["token.edit", "token.sign"],
    example_exits: &[
        // A scratch project's flows carry no token.
        (
            "teapot token edit --from @last --set /exp=4102444800 --output /tmp/token.txt",
            1,
        ),
        // No such key file in a scratch project.
        (
            "teapot token sign eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl --key @secret.txt",
            1,
        ),
        (
            "teapot token sign eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl --set '/sub=\"admin\"' --alg RS256 --key @private.pem --json",
            1,
        ),
        (
            "teapot token sign --from @last --key @secret.txt --output /tmp/token.txt",
            1,
        ),
        // bn-2r2w: --apply sends, and no engine runs offline.
        (
            "teapot token edit --apply 412 --set '/role=\"admin\"' --plan",
            2,
        ),
        // No such key file: refused before the engine is asked.
        (
            "teapot token sign --apply 412 --set '/role=\"admin\"' --key @secret.txt --yes",
            1,
        ),
    ],
    shows_captured: &["token.edit", "token.sign"],
    escape_tested_in: &[
        (
            "token.edit",
            "m6_5_token_edit.rs: claims_from_the_wire_are_escaped_in_text",
        ),
        (
            "token.sign",
            "m6_5_token_edit.rs: claims_from_the_wire_are_escaped_in_text",
        ),
    ],
    real_output: |case| {
        case(&["token", "edit", ALICE, "--set", "/role=\"admin\""], &[0]);
        case(&["token", "edit", "--from", "@last", "--set", "/a=1"], &[1]);
        case(
            &["token", "sign", ALICE, "--key", "PUBLIC-TEST-secret"],
            &[0],
        );
        case(
            &["token", "sign", ALICE, "--alg", "RS256", "--key", "x"],
            &[1],
        );
    },
    printed_as_is: &[
        ("teapot token edit --help", 0),
        ("teapot token sign --help", 0),
    ],
    ..Surface::EMPTY
};

const SECRET: &str = "PUBLIC-TEST-hmac-secret-2znx";

/// A public test key's path.
fn key_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../teapot-core/tests/token_keys")
        .join(name)
}

fn key_arg(name: &str) -> String {
    format!("@{}", key_file(name).display())
}

fn read_key(name: &str) -> Vec<u8> {
    std::fs::read(key_file(name)).expect("fixture")
}

fn hs256(claims: &Value) -> String {
    token(
        &json!({"alg": "HS256", "typ": "JWT"}),
        claims,
        b"old-signature",
    )
}

/// The signing input and the signature of a token.
fn split(text: &str) -> (&str, Vec<u8>) {
    let (input, sig) = text.rsplit_once('.').expect("dots");
    let bytes = teapot_core::codec_text::b64::decode(sig, 1 << 20)
        .expect("base64url")
        .0;
    (input, bytes)
}

fn segment_json(text: &str, n: usize) -> Value {
    let part = text.split('.').nth(n).expect("segment");
    let bytes = teapot_core::codec_text::b64::decode(part, 1 << 20)
        .expect("base64url")
        .0;
    serde_json::from_slice(&bytes).expect("json")
}

fn hmac_ok(secret: &[u8], text: &str) -> bool {
    let (input, sig) = split(text);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    ring::hmac::verify(&key, input.as_bytes(), &sig).is_ok()
}

#[test]
fn help_says_unverified_and_signed_with_your_key() {
    for (command, words) in [
        (
            "edit",
            &[
                "UNVERIFIED",
                "PATH=JSON",
                "--set-header",
                "--from",
                "TOKEN|-|@FILE",
                "0600",
            ][..],
        ),
        (
            "sign",
            &[
                "SIGNED WITH YOUR KEY",
                "@FILE|-|KEY",
                "--alg",
                "none",
                "PKCS#8",
                "0600",
            ][..],
        ),
    ] {
        let out = teapot(&["token", command, "--help"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let help = stdout(&out);
        for word in words {
            assert!(help.contains(word), "{command}: {word}: {help}");
        }
    }
    let guide = stdout(&teapot(&["guide", "tokens"]));
    assert!(guide.contains("teapot token edit --from @last"), "{guide}");
    assert!(guide.contains("teapot token sign --from @last"), "{guide}");
}

/// HS256 (a secret from a file with its newline), RS256 (the same bytes
/// OpenSSL made, both key encodings) and ES256 (ring's verifier with the
/// public key OpenSSL wrote): each round trip through the CLI.
#[test]
fn sign_round_trips_verify_with_independent_fixtures() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();

    // HS256, the secret from a file that ends in a newline; text output is
    // the token alone, the notes on standard error.
    let t = hs256(&json!({"sub": "alice"}));
    let out = run_in(
        dir,
        &["token", "sign", &t, "--key", &key_arg("hmac-secret.txt")],
        b"",
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let signed = stdout(&out);
    assert!(hmac_ok(SECRET.as_bytes(), &signed), "{signed}");
    assert!(!hmac_ok(format!("{SECRET}\n").as_bytes(), &signed));
    assert!(
        stderr(&out).contains("SIGNED WITH YOUR KEY"),
        "{}",
        stderr(&out)
    );
    // The same from standard input.
    let v = ok_json(&run_in(
        dir,
        &["token", "sign", &t, "--key", "-", "--json"],
        format!("{SECRET}\n").as_bytes(),
    ));
    assert_eq!(v["token"]["token"], signed.as_str());
    assert_eq!(v["token"]["signed"], true);
    assert_eq!(v["token"]["verified"], false);
    assert_eq!(v["token"]["key"], "an HMAC secret of 28 bytes");
    assert_eq!(v["advice"][0]["type"], "your-key");

    // RS256: the OpenSSL-signed token is made again, byte for byte, from its
    // unsigned form, with either key encoding.
    let fixtures = std::fs::read_to_string(key_file("openssl-signed.txt")).expect("fixture");
    for line in fixtures.lines().filter(|l| l.starts_with("RS256 ")) {
        let want = &line[6..];
        let (input, _) = want.rsplit_once('.').expect("dots");
        let unsigned = format!("{input}.{}", b64(b"x"));
        for pem in ["rsa2048-pkcs8.pem", "rsa2048-pkcs1.pem"] {
            let v = ok_json(&run_in(
                dir,
                &["token", "sign", &unsigned, "--key", &key_arg(pem), "--json"],
                b"",
            ));
            assert_eq!(v["token"]["token"], want, "{pem}");
            assert_eq!(v["token"]["key"], "an RSA key of 2048 bits");
        }
        // And ring verifies it with the public key.
        let (input, sig) = split(want);
        UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            read_key("rsa2048-public-pkcs1.der"),
        )
        .verify(input.as_bytes(), &sig)
        .expect("RS256 verifies");
    }

    // ES256: an HS256 token re-signed; alg follows the key.
    let v = ok_json(&run_in(
        dir,
        &[
            "token",
            "sign",
            &t,
            "--alg",
            "ES256",
            "--key",
            &key_arg("p256-pkcs8.pem"),
            "--json",
        ],
        b"",
    ));
    let made = v["token"]["token"].as_str().expect("token");
    assert_eq!(v["token"]["alg"], "ES256");
    assert_eq!(v["token"]["header"], json!({"alg": "ES256", "typ": "JWT"}));
    assert_eq!(
        v["token"]["changes"],
        json!([{"part": "header", "op": "set", "path": "/alg", "by": "signing"}])
    );
    let spki = read_key("p256-public-spki.der");
    let point = &spki[spki.len() - 65..];
    let (input, sig) = split(made);
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
        .verify(input.as_bytes(), &sig)
        .expect("ES256 verifies");
}

/// Nested edits change only what they name: the header segment and the
/// old signature are kept byte for byte, untouched claims keep their
/// order and text, and the output says UNVERIFIED.
#[test]
fn edits_of_nested_claims_keep_the_rest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = token(
        &json!({"alg": "HS256", "kid": "k1"}),
        &json!({"sub": "alice", "user": {"role": "user", "groups": ["a"]}, "exp": 1_000}),
        b"old-signature",
    );
    let args = [
        "token",
        "edit",
        &t,
        "--set",
        "/user/role=\"admin\"",
        "--set",
        "/user/groups/-=\"wheel\"",
        "--unset",
        "/exp",
        "--json",
    ];
    let v = ok_json(&run_in(tmp.path(), &args, b""));
    let d = &v["token"];
    assert_eq!(d["signed"], false);
    assert!(
        d["trust"]
            .as_str()
            .expect("trust")
            .starts_with("UNVERIFIED")
    );
    assert_eq!(v["advice"][0]["type"], "unsigned");
    let made = d["token"].as_str().expect("token");
    let (orig, new): (Vec<&str>, Vec<&str>) = (t.split('.').collect(), made.split('.').collect());
    assert_eq!(new[0], orig[0], "header untouched");
    assert_eq!(new[2], orig[2], "old signature kept");
    assert_eq!(
        d["claims"],
        json!({"sub": "alice", "user": {"role": "admin", "groups": ["a", "wheel"]}})
    );
    assert_eq!(d["claims"], segment_json(made, 1));
    assert_eq!(
        d["changes"]
            .as_array()
            .expect("changes")
            .iter()
            .map(|c| format!("{} {} {}", c["part"], c["op"], c["path"]))
            .collect::<Vec<_>>(),
        [
            r#""claims" "set" "/user/role""#,
            r#""claims" "set" "/user/groups/-""#,
            r#""claims" "unset" "/exp""#
        ]
    );

    // A header edit, from standard input, as text: the token alone on
    // standard output, UNVERIFIED on standard error.
    let out = run_in(
        tmp.path(),
        &["token", "edit", "-", "--set-header", "/kid=\"k2\""],
        format!("{t}\n").as_bytes(),
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        segment_json(&stdout(&out), 0),
        json!({"alg": "HS256", "kid": "k2"})
    );
    assert!(stderr(&out).contains("UNVERIFIED"), "{}", stderr(&out));
}

/// Each refusal has its reason, exit 1, a fix, and no byte of the key,
/// the token or a value.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of every refusal, run the same way"
)]
fn mismatched_malformed_oversized_and_bad_path_inputs_are_refused() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let marker = "TESTMARKER2znxrefuse";
    let t = hs256(&json!({"sub": marker}));
    let pkcs8 = String::from_utf8(read_key("rsa2048-pkcs8.pem")).expect("pem");
    let pem_line = pkcs8.lines().nth(3).expect("body").to_owned();
    std::fs::write(dir.join("hmac.txt"), format!("{marker}-secret")).expect("write");
    std::fs::write(
        dir.join("broken.pem"),
        pkcs8.replace(&pem_line, &format!("{pem_line}!")),
    )
    .expect("write");
    std::fs::write(
        dir.join("dup.txt"),
        token(&json!({"alg": "HS256"}), &json!({}), b"s").replacen(
            &b64(br#"{"alg":"HS256"}"#),
            &b64(br#"{"alg":"HS256","alg":"none"}"#),
            1,
        ),
    )
    .expect("write");
    let big = format!("/big=\"{}\"", "x".repeat(16 * 1024));
    let rsa = key_arg("rsa2048-pkcs8.pem");
    let (public, sec1, small) = (
        key_arg("rsa2048-public.pem"),
        key_arg("p256-sec1.pem"),
        key_arg("rsa1024-pkcs8.pem"),
    );
    let cases: Vec<(Vec<&str>, &str)> = vec![
        // An HMAC secret for RS256, a PEM key for HS256, an RSA key for ES256.
        (
            vec!["sign", &t, "--alg", "RS256", "--key", "@hmac.txt"],
            "key-mismatch",
        ),
        (vec!["sign", &t, "--key", &rsa], "key-mismatch"),
        (
            vec!["sign", &t, "--alg", "ES256", "--key", &rsa],
            "key-mismatch",
        ),
        (
            vec!["sign", &t, "--alg", "RS256", "--key", &public],
            "key-mismatch",
        ),
        // Malformed keys.
        (
            vec!["sign", &t, "--alg", "RS256", "--key", "@broken.pem"],
            "bad-key",
        ),
        (
            vec!["sign", &t, "--alg", "ES256", "--key", &sec1],
            "bad-key",
        ),
        (
            vec!["sign", &t, "--alg", "RS256", "--key", &small],
            "bad-key",
        ),
        // Algorithms.
        (
            vec!["sign", &t, "--alg", "none", "--key", "@hmac.txt"],
            "alg-refused",
        ),
        (
            vec!["sign", &t, "--alg", "ES512", "--key", "@hmac.txt"],
            "alg-refused",
        ),
        (
            vec![
                "sign",
                &t,
                "--set-header",
                "/alg=\"RS256\"",
                "--key",
                "@hmac.txt",
            ],
            "alg-refused",
        ),
        // Edits.
        (vec!["edit", &t, "--set", "sub=1"], "bad-edit"),
        (vec!["edit", &t, "--set", "/nope/deeper=1"], "bad-edit"),
        (vec!["edit", &t, "--set", "/a~2=1"], "bad-edit"),
        (vec!["edit", &t, "--set", "/role=admin"], "bad-edit"),
        (vec!["edit", &t, "--unset", "/absent"], "bad-edit"),
        (vec!["edit", &t, "--set", &big], "edit-too-large"),
        (vec!["edit", "@dup.txt", "--set", "/a=1"], "duplicate-key"),
        (
            vec!["sign", "@dup.txt", "--key", "@hmac.txt"],
            "duplicate-key",
        ),
        (vec!["edit", &t], "invalid-arguments"),
        (vec!["sign", "-", "--key", "-"], "invalid-arguments"),
    ];
    for (args, reason) in cases {
        let mut all = vec!["token"];
        all.extend(&args);
        all.push("--json");
        let out = run_in(dir, &all, t.as_bytes());
        let e = error_json(&out, 1);
        assert_eq!(e["reason"], reason, "{args:?}: {e}");
        assert!(
            e["fix"].as_str().is_some_and(|f| f.starts_with("teapot ")),
            "{e}"
        );
        let said = format!("{}{}", stdout(&out), stderr(&out));
        for secret in [marker, &t, &pem_line, &format!("{marker}-secret")] {
            assert!(!said.contains(secret), "{args:?}: {said}");
        }
        // The error is not masked to nothing: it says what is wrong.
        assert!(!said.contains("[REDACTED]"), "{args:?}: {said}");
    }
    // Too many changes.
    let mut many = vec!["token", "edit", &t];
    for _ in 0..65 {
        many.extend(["--set", "/a=1"]);
    }
    many.push("--json");
    assert_eq!(
        error_json(&run_in(dir, &many, b""), 1)["reason"],
        "edit-too-large"
    );
}

/// `--output` writes the token alone, mode 0600, and the reply leaves it
/// out.
#[test]
fn output_writes_a_private_file_and_not_the_reply() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = hs256(&json!({"sub": "alice"}));
    std::fs::write(tmp.path().join("k.txt"), SECRET).expect("write");
    let v = ok_json(&run_in(
        tmp.path(),
        &[
            "token", "sign", &t, "--key", "@k.txt", "-o", "out.txt", "--json",
        ],
        b"",
    ));
    // The CLI makes the path absolute against its own directory, which may
    // be the temporary directory through a symbolic link.
    let path = PathBuf::from(v["token"]["path"].as_str().expect("path"));
    assert!(path.ends_with("out.txt"), "{}", path.display());
    assert_eq!(
        path.canonicalize().expect("written"),
        tmp.path().join("out.txt").canonicalize().expect("there")
    );
    assert_eq!(v["token"]["mode"], "0600");
    assert!(v["token"].get("token").is_none(), "{v}");
    let written = std::fs::read_to_string(&path).expect("written");
    let made = written.strip_suffix('\n').expect("one newline");
    assert!(hmac_ok(SECRET.as_bytes(), made));
    assert!(!v.to_string().contains(made));
    let bits = std::fs::metadata(&path).expect("meta").permissions().mode();
    assert_eq!(bits & 0o777, 0o600);
    // The written token reads back as input.
    let back = ok_json(&run_in(
        tmp.path(),
        &["token", "decode", "@out.txt", "--json"],
        b"",
    ));
    assert_eq!(back["token"]["claims"]["sub"], "alice");
}

/// `--from` takes the flow's token as `token decode` does: one token is
/// taken, several need `--occurrence`, and the reply names the flow.
#[test]
fn from_a_flow_edits_and_signs_its_token() {
    let alice = hs256(&json!({"sub": "alice", "role": "user"}));
    let bob = hs256(&json!({"sub": "bob"}));
    let one = flow(crate::flows::Spec {
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"Authorization".to_vec(),
                format!("Bearer {alice}").into_bytes(),
            ),
        ],
        ..spec("/me")
    });
    let two = flow(crate::flows::Spec {
        path: format!("/x?id_token={bob}").into_bytes(),
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"Authorization".to_vec(),
                format!("Bearer {alice}").into_bytes(),
            ),
        ],
        ..spec("/")
    });
    let (tmp, root) = store_flows(&[one, two]);
    std::fs::write(tmp.path().join("k.txt"), SECRET).expect("write");
    let key = format!("@{}", tmp.path().join("k.txt").display());

    let v = ok_json(&project_run(
        &root,
        &[
            "token",
            "sign",
            "--from",
            "1",
            "--set",
            "/role=\"admin\"",
            "--key",
            &key,
        ],
    ));
    let d = &v["token"];
    assert_eq!(d["source"], "flow");
    assert_eq!(d["flow"], 1);
    assert_eq!(d["location"], "request header authorization");
    assert_eq!(d["occurrence"], 1);
    assert_eq!(d["claims"], json!({"sub": "alice", "role": "admin"}));
    assert!(hmac_ok(
        SECRET.as_bytes(),
        d["token"].as_str().expect("token")
    ));

    // Two different tokens: refused without --occurrence, as decode is.
    let e = error_json(
        &project_run(&root, &["token", "edit", "--from", "2", "--set", "/a=1"]),
        1,
    );
    assert_eq!(e["reason"], "ambiguous-token", "{e}");
    let v = ok_json(&project_run(
        &root,
        &[
            "token",
            "edit",
            "--from",
            "2",
            "--occurrence",
            "2",
            "--set",
            "/a=1",
        ],
    ));
    assert_eq!(v["token"]["claims"], json!({"sub": "bob", "a": 1}));
    assert!(
        v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "more-tokens"),
        "{v}"
    );
}

#[test]
fn claims_from_the_wire_are_escaped_in_text() {
    let evil = "\u{1b}]0;pwned\u{7}\u{1b}[2J";
    let t = hs256(&json!({"sub": evil}));
    let mut one = flow(spec("/"));
    one.request.headers.push(
        b"Authorization".to_vec(),
        format!("Bearer {t}").into_bytes(),
    );
    let (tmp, root) = store_flows(&[one]);
    std::fs::write(tmp.path().join("k.txt"), SECRET).expect("write");
    let key = format!("@{}", tmp.path().join("k.txt").display());
    let project = root.to_str().expect("utf-8");
    // With --output the reply's facts are the text output.
    for (n, args) in [
        vec!["token", "edit", "--from", "1", "--set", "/a=1"],
        vec!["token", "sign", "--from", "1", "--key", &key],
    ]
    .into_iter()
    .enumerate()
    {
        let file = tmp.path().join(format!("t{n}.txt"));
        let file = file.to_str().expect("utf-8");
        let mut all = args.clone();
        all.extend(["--output", file, "--project", project, "--format", "text"]);
        let out = run_in(tmp.path(), &all, b"");
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let text = stdout(&out);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{7}'),
            "{text:?}"
        );
        assert!(text.contains("pwned"), "{text}");
    }
}

/// The instrumented check: an engine logging at `trace`; a key, a token
/// and claims carrying markers; every way of giving them (argv, standard
/// input, a file, a flow); the errors; then the logs, the audit log and
/// every output. The claims marker may appear only in a successful call's
/// standard output (the claims it shows); the key, the input token, its
/// signature and every made token never outside standard output.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one engine run: every call, then every surface"
)]
fn keys_and_tokens_never_reach_the_logs_the_audit_log_or_an_error() {
    let world = crate::macros_run::World::with_log(&[], Some("trace"));
    let claim = "TESTMARKER2znxclaim";
    let sig = "TESTMARKER2znxsignature";
    let secret = "TESTMARKER2znxkey";
    let t = token(
        &json!({"alg": "HS256", "typ": "JWT"}),
        &json!({"sub": claim}),
        sig.as_bytes(),
    );
    let other = token(
        &json!({"alg": "HS256"}),
        &json!({"sub": format!("{claim}-2")}),
        sig.as_bytes(),
    );
    let sig_text = b64(sig.as_bytes());
    let id = import_tokens(&world, &t, &other);
    let root = world.root();
    std::fs::write(root.join("tok.txt"), &t).expect("token file");
    std::fs::write(root.join("key.txt"), secret).expect("key file");
    let pkcs8 = String::from_utf8(read_key("rsa2048-pkcs8.pem")).expect("pem");
    let pem_line = pkcs8.lines().nth(3).expect("body").to_owned();
    let tok_file = format!("@{}", root.join("tok.txt").display());
    let key_file_arg = format!("@{}", root.join("key.txt").display());
    let rsa = key_arg("rsa2048-pkcs8.pem");
    let set = format!("/note=\"{claim}-set\"");

    let mut outputs = Vec::new();
    let mut call = |args: &[&str], input: &[u8], want: i32| {
        let mut cmd = world.command(args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn");
        child
            .stdin
            .take()
            .expect("piped")
            .write_all(input)
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        outputs.push((args.join(" "), out));
    };
    for format in ["--json", "--format=text"] {
        call(&["token", "edit", &t, "--set", &set, format], b"", 0);
        call(
            &["token", "edit", "-", "--set", &set, format],
            t.as_bytes(),
            0,
        );
        call(&["token", "edit", &tok_file, "--set", &set, format], b"", 0);
        call(
            &[
                "token",
                "edit",
                "--from",
                &id,
                "--occurrence",
                "1",
                "--set",
                &set,
                format,
            ],
            b"",
            0,
        );
        call(
            &["token", "sign", &t, "--key", &key_file_arg, format],
            b"",
            0,
        );
        call(
            &["token", "sign", &t, "--key", "-", format],
            secret.as_bytes(),
            0,
        );
        call(&["token", "sign", &t, "--key", secret, format], b"", 0);
        call(
            &["token", "sign", "-", "--key", &key_file_arg, format],
            t.as_bytes(),
            0,
        );
        call(
            &[
                "token", "sign", &t, "--alg", "RS256", "--key", &rsa, "--set", &set, format,
            ],
            b"",
            0,
        );
        call(
            &[
                "token",
                "sign",
                "--from",
                &id,
                "--occurrence",
                "1",
                "--key",
                &key_file_arg,
                format,
            ],
            b"",
            0,
        );
        // Refusals: a key of the wrong kind each way, a bad path, an
        // ambiguous flow, two inputs.
        call(
            &[
                "token", "sign", &t, "--alg", "RS256", "--key", secret, format,
            ],
            b"",
            1,
        );
        call(&["token", "sign", &t, "--key", &rsa, format], b"", 1);
        call(&["token", "edit", &t, "--set", "/nope/x=1", format], b"", 1);
        call(
            &["token", "edit", "--from", &id, "--set", &set, format],
            b"",
            1,
        );
        call(
            &["token", "sign", &t, "--from", &id, "--key", secret, format],
            b"",
            1,
        );
    }

    // Every made token, from the successful JSON outputs.
    let mut made = Vec::new();
    for (args, out) in &outputs {
        if code(out) == 0 && args.ends_with("--json") {
            let v: Value = serde_json::from_str(stdout(out).trim()).expect("json");
            made.push(v["token"]["token"].as_str().expect("token").to_owned());
        }
    }
    assert_eq!(made.len(), 10);
    let mut never: Vec<&str> = vec![secret, &t, sig, &sig_text, &pem_line];
    never.extend(made.iter().map(String::as_str));
    for (args, out) in &outputs {
        let (so, se) = (stdout(out), stderr(out));
        for s in [secret, &pem_line, sig] {
            assert!(
                !so.contains(s) && !se.contains(s),
                "{args}: holds a secret:\n{so}\n{se}"
            );
        }
        // An edited token keeps the old signature (that is what it is); a
        // signed one does not, and no reply carries it elsewhere.
        if args.contains("token sign") || code(out) != 0 {
            assert!(!so.contains(&sig_text), "{args}: the old signature: {so}");
        }
        for s in &never {
            assert!(!se.contains(s), "{args}: a secret in stderr: {se}");
        }
        assert!(!se.contains(claim), "{args}: the claim in stderr: {se}");
        if code(out) != 0 {
            assert!(!so.contains(claim), "{args}: {so}");
        } else if args.ends_with("--json") {
            assert!(
                so.contains(claim),
                "{args}: the claims are the output: {so}"
            );
        }
    }
    let mut stored: Vec<&str> = never.clone();
    stored.push(claim);
    assert_not_stored(&world, &stored);
}

/// The entries of `key-material.txt` (public test keys in the encodings an
/// HMAC secret is never), and the PEM and JWK ones after a byte order mark.
fn key_material() -> Vec<(String, String)> {
    let fixture = String::from_utf8(read_key("key-material.txt")).expect("text");
    let mut out: Vec<(String, String)> = fixture
        .split("\n=== ")
        .skip(1)
        .map(|entry| {
            let (name, text) = entry.split_once('\n').expect("a name line");
            (name.to_owned(), text.trim_end_matches('\n').to_owned())
        })
        .collect();
    let public = String::from_utf8(read_key("rsa2048-public.pem")).expect("pem");
    let private = String::from_utf8(read_key("p256-pkcs8.pem")).expect("pem");
    let jwk = out
        .iter()
        .find(|(n, _)| n == "jwk-rsa")
        .expect("jwk-rsa")
        .1
        .clone();
    out.push((
        "jwk after 10 000 braces".to_owned(),
        format!("{}{jwk}", "{".repeat(10_000)),
    ));
    for (name, text) in [
        ("pem-public", public),
        ("pem-private", private),
        ("jwk-rsa", jwk),
    ] {
        out.push((format!("{name} after a BOM"), format!("\u{feff}{text}")));
    }
    out
}

/// One `token sign` run with key material as the key.
struct KeyCase {
    label: String,
    args: Vec<String>,
    input: Vec<u8>,
    /// Words of the key long enough to be its bytes.
    words: Vec<String>,
}

impl KeyCase {
    /// What is wrong with the run: it must be `key-mismatch` with a fix,
    /// and say no word of the key.
    fn run(&self, dir: &Path) -> Vec<String> {
        let args: Vec<&str> = self.args.iter().map(String::as_str).collect();
        let out = run_in(dir, &args, &self.input);
        let said = format!("{}{}", stdout(&out), stderr(&out));
        let e = serde_json::from_str(stderr(&out).trim())
            .map_or(Value::Null, |v: Value| v["error"].clone());
        let mut failed = Vec::new();
        let fix_ok = e["fix"].as_str().is_some_and(|f| f.starts_with("teapot "));
        if code(&out) != 1 || e["reason"] != "key-mismatch" || !fix_ok {
            failed.push(format!("{}: exit {}, {e}", self.label, code(&out)));
        }
        if let Some(w) = self.words.iter().find(|w| said.contains(w.as_str())) {
            failed.push(format!("{}: said key bytes {}", self.label, &w[..8]));
        }
        failed
    }
}

/// th-3jgvxw: no public or private key, in any encoding the fixture holds
/// (OpenSSH, RFC 4716, base64 and base64url DER, JWK, JWKS, PEM after a
/// preamble or a byte order mark), is an HMAC secret for HS256, HS384 or
/// HS512, whether given as text, as @FILE or on standard input: each is
/// `key-mismatch` with a fix, and no byte of the key is said. A raw DER
/// file is not text, so it never reaches the signing. A plain secret signs
/// all three ways.
#[test]
fn key_material_is_never_an_hmac_secret_however_it_is_given() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let t = hs256(&json!({"sub": "alice"}));
    let entries = key_material();
    assert!(entries.len() >= 36, "{}", entries.len());
    let mut cases: Vec<KeyCase> = Vec::new();
    for (i, (name, text)) in entries.iter().enumerate() {
        let file = dir.join(format!("key-{i}.txt"));
        std::fs::write(&file, text).expect("write");
        // Words long enough to be key bytes, which no output may hold.
        let words: Vec<String> = text
            .split(|c: char| c.is_whitespace() || c == '"')
            .filter(|w| w.len() >= 20)
            .map(str::to_owned)
            .collect();
        for alg in ["HS256", "HS384", "HS512"] {
            let forms = [
                ("literal", format!("--key={text}"), Vec::new()),
                ("@FILE", format!("--key=@{}", file.display()), Vec::new()),
                ("stdin", "--key=-".to_owned(), text.clone().into_bytes()),
            ];
            for (form, key, input) in forms {
                let args = ["token", "sign", &t, "--alg", alg, &key, "--json"]
                    .map(str::to_owned)
                    .to_vec();
                cases.push(KeyCase {
                    label: format!("{name}, {alg}, {form}"),
                    args,
                    input,
                    words: words.clone(),
                });
            }
        }
    }
    let failures: Vec<String> = std::thread::scope(|scope| {
        // Every worker starts before any is joined.
        let mut workers = Vec::new();
        for chunk in cases.chunks(cases.len().div_ceil(8)) {
            workers.push(
                scope.spawn(move || chunk.iter().flat_map(|c| c.run(dir)).collect::<Vec<_>>()),
            );
        }
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("worker"))
            .collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // Raw DER through @FILE: not text, refused before any signing.
    for name in ["rsa2048-public-pkcs1.der", "p256-public-spki.der"] {
        let key = format!("--key={}", key_arg(name));
        let out = run_in(
            dir,
            &["token", "sign", &t, "--alg", "HS256", &key, "--json"],
            b"",
        );
        assert_eq!(error_json(&out, 1)["reason"], "input-not-utf8", "{name}");
    }
    // A plain secret still signs, all three ways, one with braces too.
    for secret in [SECRET, "PUBLIC-TEST-p@ss{word}2024"] {
        let file = dir.join("secret.txt");
        std::fs::write(&file, secret).expect("write");
        let forms = [
            (format!("--key={secret}"), Vec::new()),
            (format!("--key=@{}", file.display()), Vec::new()),
            ("--key=-".to_owned(), secret.as_bytes().to_vec()),
        ];
        for (key, input) in forms {
            let v = ok_json(&run_in(dir, &["token", "sign", &t, &key, "--json"], &input));
            assert!(hmac_ok(
                secret.as_bytes(),
                v["token"]["token"].as_str().expect("token")
            ));
        }
    }
}

/// th-3lsg6j: an edit that leaves the header and claims the same bytes
/// does not claim the old signature no longer matches: the token is the
/// one given, UNVERIFIED and unchanged.
#[test]
fn a_no_op_edit_says_the_token_is_unchanged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let t = hs256(&json!({"sub": "alice"}));
    for change in [
        ["--set-header", "/alg=\"HS256\""],
        ["--set", "/sub=\"alice\""],
    ] {
        let mut args = vec!["token", "edit", &t];
        args.extend(change);
        let text = run_in(tmp.path(), &args, b"");
        assert_eq!(code(&text), 0, "{}", stderr(&text));
        assert_eq!(stdout(&text).trim(), t);
        assert!(
            stderr(&text).contains("UNVERIFIED: unchanged"),
            "{}",
            stderr(&text)
        );
        assert!(
            !stderr(&text).contains("no longer matches"),
            "{}",
            stderr(&text)
        );
        args.push("--json");
        let v = ok_json(&run_in(tmp.path(), &args, b""));
        let trust = v["token"]["trust"].as_str().expect("trust");
        assert!(trust.starts_with("UNVERIFIED: unchanged"), "{trust}");
        assert_eq!(v["token"]["token"], t.as_str());
        assert_eq!(v["token"]["verified"], false);
        assert!(
            v["advice"]
                .as_array()
                .expect("advice")
                .iter()
                .any(|a| a["type"] == "unchanged"),
            "{v}"
        );
    }
    // A real change still says the old signature no longer matches.
    let v = ok_json(&run_in(
        tmp.path(),
        &["token", "edit", &t, "--set", "/sub=\"bob\"", "--json"],
        b"",
    ));
    let trust = v["token"]["trust"].as_str().expect("trust");
    assert!(trust.contains("no longer matches"), "{trust}");
}

/// th-1m3lxp: a token whose header has `crit`, or `b64` other than true,
/// is refused by decode, edit and sign alike (`unsupported-header`, with a
/// fix), given as text or taken from a flow; an edit that adds one is
/// refused too. Its claims are never shown misread.
#[test]
fn a_header_with_crit_or_b64_is_refused_by_decode_edit_and_sign() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    // The review's reproducer: b64 false, crit ["b64"].
    let unencoded = "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19.e30.c2ln";
    let crit = token(
        &json!({"alg": "HS256", "crit": ["exp"], "exp": 1}),
        &json!({"sub": "TESTMARKER2znxcrit"}),
        b"s",
    );
    let refuse = |out: &std::process::Output, what: &str| {
        let e = error_json(out, 1);
        assert_eq!(e["reason"], "unsupported-header", "{what}: {e}");
        assert!(
            e["fix"]
                .as_str()
                .is_some_and(|f| f.starts_with("teapot guide tokens")),
            "{what}: {e}"
        );
        let said = format!("{}{}", stdout(out), stderr(out));
        assert!(
            !said.contains("TESTMARKER2znxcrit") && !said.contains(unencoded),
            "{said}"
        );
    };
    for t in [unencoded, crit.as_str()] {
        refuse(
            &run_in(dir, &["token", "decode", t, "--json"], b""),
            "decode",
        );
        refuse(
            &run_in(dir, &["token", "decode", "-", "--json"], t.as_bytes()),
            "decode -",
        );
        refuse(
            &run_in(dir, &["token", "edit", t, "--set", "/a=1", "--json"], b""),
            "edit",
        );
        refuse(
            &run_in(dir, &["token", "sign", t, "--key", SECRET, "--json"], b""),
            "sign",
        );
    }
    let t = hs256(&json!({"sub": "alice"}));
    for change in ["/crit=[\"b64\"]", "/b64=false"] {
        let args = ["token", "edit", &t, "--set-header", change, "--json"];
        refuse(&run_in(dir, &args, b""), change);
        let args = [
            "token",
            "sign",
            &t,
            "--set-header",
            change,
            "--key",
            SECRET,
            "--json",
        ];
        refuse(&run_in(dir, &args, b""), change);
    }
    // b64 true is the default and is read as usual.
    let plain = token(
        &json!({"alg": "HS256", "b64": true}),
        &json!({"sub": "a"}),
        b"s",
    );
    let v = ok_json(&run_in(dir, &["token", "decode", &plain, "--json"], b""));
    assert_eq!(v["token"]["claims"], json!({"sub": "a"}), "{v}");

    // From a flow: the search finds it, and every command refuses it.
    let one = flow(crate::flows::Spec {
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"Authorization".to_vec(),
                format!("Bearer {crit}").into_bytes(),
            ),
        ],
        ..spec("/me")
    });
    let (_tmp, root) = store_flows(&[one]);
    refuse(
        &project_run(&root, &["token", "decode", "--from", "1"]),
        "decode --from",
    );
    refuse(
        &project_run(&root, &["token", "edit", "--from", "1", "--set", "/a=1"]),
        "edit --from",
    );
    refuse(
        &project_run(&root, &["token", "sign", "--from", "1", "--key", SECRET]),
        "sign --from",
    );
}
