//! The baseline file: round trip, digest, limits charged as read,
//! versions, redaction.

use super::*;
use crate::findings::fingerprint;
use crate::points::PointId;

const SHAPE_A: &str = "s1-0123456789abcdef0123456789abcdef";
const SHAPE_B: &str = "s1-fedcba9876543210fedcba9876543210";

fn run() -> Run {
    Run {
        kind: "scan".to_owned(),
        state: "completed".to_owned(),
        end_reason: None,
        complete: true,
        incomplete: None,
        profile: "standard".to_owned(),
        active: true,
        passive: false,
        checks: vec!["xss.reflected".to_owned(), "lab.gated".to_owned()],
        checks_partial: Some(false),
        classes: vec!["query".to_owned()],
        methods: "get".to_owned(),
        session: None,
        scope: vec!["127.0.0.1".to_owned()],
        planned: Planned {
            endpoints: 2,
            points: 2,
            work: 4,
        },
        progress: Progress {
            endpoints_done: 2,
            work_ran: 4,
            ..Progress::default()
        },
        challenged: Challenged::default(),
    }
}

fn head(name: &str) -> Head {
    Head {
        name: name.to_owned(),
        saved: "2026-12-14T00:00:00Z".to_owned(),
        teapot: "0.1.0".to_owned(),
        source: Source {
            job: 7,
            ..Source::default()
        },
        run: run(),
    }
}

fn test(shape: &str, point: Option<&str>, check: &str, clean: bool) -> Test {
    Test {
        shape_key: shape.to_owned(),
        point_id: point.map(str::to_owned),
        check: check.to_owned(),
        clean,
    }
}

fn facts(shape: &str, template: &str) -> EndpointFacts {
    EndpointFacts {
        shape_key: shape.to_owned(),
        method: "GET".to_owned(),
        origin: "http://127.0.0.1:8080".to_owned(),
        template: template.to_owned(),
    }
}

fn finding(shape: &str, point: Option<&str>, title: &str) -> Finding {
    Finding {
        fingerprint: fingerprint("lab.gated", shape, point).as_str().to_owned(),
        check: "lab.gated".to_owned(),
        endpoint: shape.to_owned(),
        point: point.map(str::to_owned),
        severity: Severity::High,
        confidence: Confidence::Firm,
        state: FindingState::Open,
        title: title.to_owned(),
    }
}

fn evidence() -> Evidence {
    Evidence {
        tests: vec![
            test(SHAPE_B, Some("p1:query:q"), "lab.gated", true),
            test(SHAPE_A, Some("p1:query:page"), "xss.reflected", false),
            test(SHAPE_A, Some("p1:query:page"), "lab.gated", true),
            test(SHAPE_A, None, "lab.gated", true),
        ],
        endpoints: vec![facts(SHAPE_A, "/a"), facts(SHAPE_B, "/b")],
        findings: vec![finding(SHAPE_A, Some("p1:query:page"), "Found it")],
    }
}

fn built(name: &str) -> RunBaseline {
    assemble(
        head(name),
        evidence(),
        &Redactor::standard(),
        &Limits::DEFAULT,
    )
    .expect("builds")
    .into_baseline()
}

#[test]
fn a_built_baseline_is_sorted_settled_and_reads_back_the_same() {
    let b = built("main");
    assert_eq!(b.endpoints.len(), 2);
    assert_eq!(b.endpoints[0].key, SHAPE_A);
    assert_eq!(b.endpoints[0].checks, ["lab.gated"]);
    let page = &b.endpoints[0].points[0];
    assert_eq!(page.checks, ["lab.gated"]);
    // The run that did not finish is never counted as evaluated.
    assert_eq!(page.unfinished, ["xss.reflected"]);
    assert_eq!(b.run.checks, ["lab.gated", "xss.reflected"]);
    assert_eq!(b.evaluations(), (3, 1));
    let bytes = b.to_bytes();
    assert!(bytes.starts_with(br#"{"format":"teapot-baseline","version":1,"#));
    let back = read(&bytes, &Limits::DEFAULT).expect("reads");
    assert_eq!(back, b);
    assert_eq!(
        back.to_bytes(),
        bytes,
        "the same baseline is the same bytes"
    );
}

#[test]
fn the_digest_ignores_what_is_local_to_a_project() {
    let a = built("main");
    let mut b = assemble(
        Head {
            source: Source {
                job: 99,
                accounting_run: Some("nightly".to_owned()),
                started: Some("2026-01-01T00:00:00Z".to_owned()),
                ended: None,
            },
            saved: "2027-01-01T00:00:00Z".to_owned(),
            ..head("other")
        },
        evidence(),
        &Redactor::standard(),
        &Limits::DEFAULT,
    )
    .expect("builds")
    .into_baseline();
    assert_eq!(a.digest, b.digest);
    b.findings[0].state = FindingState::Dismissed;
    assert_ne!(a.digest, b.content_digest());
}

#[test]
fn a_test_with_no_site_map_endpoint_is_refused() {
    let mut e = evidence();
    e.endpoints.pop();
    let err =
        assemble(head("main"), e, &Redactor::standard(), &Limits::DEFAULT).expect_err("refused");
    assert_eq!(err, AssembleError::NoEndpoint(SHAPE_B.to_owned()));
}

/// The file of `built("main")` with `edit` applied to its text.
fn edited(edit: impl FnOnce(String) -> String) -> Vec<u8> {
    edit(String::from_utf8(built("main").to_bytes()).expect("utf-8")).into_bytes()
}

#[test]
fn another_version_is_refused_before_the_rest_is_read() {
    // The rest is not even JSON: the version stops the read first.
    let file = br#"{"format": "teapot-baseline", "version": 2, "endpoints": [[[[[["#;
    let err = read(file, &Limits::DEFAULT).expect_err("refused");
    assert_eq!(err, FileError::UnsupportedVersion { found: 2 });
    assert!(err.to_string().contains("reads version 1 only"), "{err}");
    let err = read(
        br#"{"version": 1, "format": "teapot-baseline"}"#,
        &Limits::DEFAULT,
    )
    .expect_err("order");
    assert_eq!(err, FileError::NotABaseline);
    let err = read(
        br#"{"format": "teapot-findings", "version": 1}"#,
        &Limits::DEFAULT,
    )
    .expect_err("format");
    assert_eq!(err, FileError::NotABaseline);
}

#[test]
fn another_identity_version_is_refused() {
    let file = edited(|t| t.replace("\"fingerprint\":1", "\"fingerprint\":2"));
    let err = read(&file, &Limits::DEFAULT).expect_err("refused");
    assert!(
        matches!(
            err,
            FileError::UnsupportedIdentity {
                what: "fingerprint",
                found: 2,
                known: 1
            }
        ),
        "{err:?}"
    );
}

#[test]
fn a_changed_file_does_not_match_its_digest() {
    let file = edited(|t| t.replace("Found it", "Found it again"));
    let err = read(&file, &Limits::DEFAULT).expect_err("refused");
    assert_eq!(err, FileError::DigestMismatch);
}

#[test]
fn unknown_fields_and_bad_identities_are_refused() {
    for (what, file) in [
        (
            "unknown top key",
            edited(|t| t.replacen("\"name\"", "\"extra\":1,\"name\"", 1)),
        ),
        (
            "unknown nested key",
            edited(|t| t.replacen("\"method\"", "\"extra\":1,\"method\"", 1)),
        ),
        ("bad shape key", edited(|t| t.replace(SHAPE_B, "s1-nothex"))),
        ("trailing bytes", edited(|t| t + "{}")),
    ] {
        let err = read(&file, &Limits::DEFAULT).expect_err(what);
        assert!(
            matches!(err, FileError::Malformed { .. } | FileError::Invalid { .. }),
            "{what}: {err:?}"
        );
    }
}

#[test]
fn a_parse_error_quotes_no_string_of_the_file() {
    let file = edited(|t| t.replace("\"Found it\"", "{\"secret\": \"hunter2-marker\"}"));
    let err = read(&file, &Limits::DEFAULT).expect_err("refused");
    assert!(!err.to_string().contains("hunter2"), "{err}");
}

#[test]
fn limits_are_charged_as_the_file_is_read() {
    let b = built("main");
    let bytes = b.to_bytes();
    let tight = |edit: fn(&mut Limits)| {
        let mut l = Limits::DEFAULT;
        edit(&mut l);
        read(&bytes, &l).expect_err("over")
    };
    assert_eq!(
        tight(|l| l.max_bytes = 100),
        FileError::TooLarge { limit: 100 }
    );
    assert_eq!(
        tight(|l| l.max_endpoints = 1),
        FileError::TooMany {
            what: "endpoints",
            limit: 1
        }
    );
    assert_eq!(
        tight(|l| l.max_points = 1),
        FileError::TooMany {
            what: "insertion points",
            limit: 1
        }
    );
    assert_eq!(
        tight(|l| l.max_evaluations = 2),
        FileError::TooMany {
            what: "evaluations",
            limit: 2
        }
    );
    assert_eq!(
        tight(|l| l.max_findings = 0),
        FileError::TooMany {
            what: "findings",
            limit: 0
        }
    );
    assert_eq!(tight(|l| l.max_text = 4), FileError::TooLong { limit: 4 });
    assert_eq!(
        tight(|l| l.max_entries = 10),
        FileError::TooMany {
            what: "entries",
            limit: 10
        }
    );
}

#[test]
fn a_list_over_its_limit_stops_the_read_at_the_limit() {
    // 300,000 endpoints that are each `{}`: refused at the limit, while
    // reading, not after every one is built (the elements are not even
    // valid, so a reader that built first would report that instead).
    let mut file = String::from(r#"{"format":"teapot-baseline","version":1,"endpoints":["#);
    let mut l = Limits::DEFAULT;
    l.max_endpoints = 1000;
    for _ in 0..300_000 {
        file.push_str(r#"{"key":"s1-0123456789abcdef0123456789abcdef","method":"GET","origin":"o","template":"/"},"#);
    }
    file.push_str("{}]}");
    let err = read(file.as_bytes(), &l).expect_err("over");
    assert_eq!(
        err,
        FileError::TooMany {
            what: "endpoints",
            limit: 1000
        }
    );
}

#[test]
fn deep_nesting_is_refused_where_it_starts() {
    let mut file = String::from(r#"{"format":"teapot-baseline","version":1,"endpoints":"#);
    file.push_str(&"[".repeat(100_000));
    let err = read(file.as_bytes(), &Limits::DEFAULT).expect_err("refused");
    assert!(matches!(err, FileError::Malformed { .. }), "{err:?}");
}

#[test]
fn types_are_not_read_outside_the_reader() {
    let point = r#"{"id": "p1:query:q"}"#;
    assert!(serde_json::from_str::<Point>(point).is_err());
}

#[test]
fn redaction_masks_secrets_and_keeps_identities_comparable() {
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl";
    let mut e = evidence();
    e.endpoints[0].template = format!("/reset/{JWT}");
    e.findings[0].title = format!("token leaked: Bearer {JWT}");
    let mut h = head("main");
    h.run.scope.push(format!("app.example.test path /x/{JWT}"));
    let sealed = assemble(h, e, &Redactor::standard(), &Limits::DEFAULT).expect("builds");
    assert!(sealed.masked() >= 3, "{}", sealed.masked());
    let text = String::from_utf8(sealed.bytes().to_vec()).expect("utf-8");
    assert!(!text.contains(JWT), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    // Idempotent: sealing again changes nothing.
    let again = sealed
        .baseline()
        .clone()
        .seal(&Redactor::standard(), &Limits::DEFAULT)
        .expect("seals");
    assert_eq!(again.masked(), 0);
    assert_eq!(again.baseline(), sealed.baseline());
    assert_eq!(again.bytes(), sealed.bytes());
}

#[test]
fn a_point_id_the_rules_would_change_becomes_a_stable_hash() {
    let r = Redactor::standard();
    let secret = "p1:query:AKIAIOSFODNN7EXAMPLE";
    let portable = portable_point(&r, secret);
    assert!(portable.starts_with("p1:query:~"), "{portable}");
    assert!(portable.parse::<PointId>().is_ok(), "{portable}");
    assert_eq!(portable, portable_point(&r, secret), "stable");
    assert_eq!(portable_point(&r, &portable), portable, "idempotent");
    assert_eq!(portable_point(&r, "p1:query:page"), "p1:query:page");
}

#[test]
fn names_follow_the_rules() {
    for good in ["main", "release-1.2", "a_b", "x"] {
        assert!(valid_name(good), "{good}");
    }
    for bad in ["", ".hidden", "-flag", "a b", "a/b", &"x".repeat(65)] {
        assert!(!valid_name(bad), "{bad}");
    }
}

const AKIA: &str = "AKIAIOSFODNN7EXAMPLE";
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.Y2FuYXJ5c2lnbmF0dXJlY2FuYXJ5";

/// `b` with `edit` applied to `field` and its digest recomputed (unless the
/// digest is the field), as a file.
pub(super) fn file_of(
    mut b: RunBaseline,
    field: &str,
    edit: &dyn Fn(&mut RunBaseline, &str),
    canary: &str,
) -> Vec<u8> {
    if field != "digest" {
        b.digest = b.content_digest();
    }
    edit(&mut b, canary);
    if field != "digest" {
        b.digest = b.content_digest();
    }
    b.to_bytes()
}

/// Every string field of the format, each with a way to put a value in it
/// (review th-3sqdct). The enums (severity, confidence, finding state) are
/// edited in the file's text by [`every_enum`].
#[allow(clippy::type_complexity)]
pub(super) fn every_field() -> Vec<(&'static str, Box<dyn Fn(&mut RunBaseline, &str)>)> {
    let s = |f: fn(&mut RunBaseline, &str)| -> Box<dyn Fn(&mut RunBaseline, &str)> { Box::new(f) };
    vec![
        ("name", s(|b, c| b.name = c.to_owned())),
        ("saved", s(|b, c| b.saved = format!("token={c}"))),
        ("teapot", s(|b, c| b.teapot = format!("0.1.0-{c}"))),
        ("digest", s(|b, c| b.digest = format!("sha256:{c}"))),
        (
            "source.accounting_run",
            s(|b, c| b.source.accounting_run = Some(c.to_owned())),
        ),
        (
            "source.started",
            s(|b, c| b.source.started = Some(format!("token={c}"))),
        ),
        (
            "source.ended",
            s(|b, c| b.source.ended = Some(c.to_owned())),
        ),
        ("run.kind", s(|b, c| b.run.kind = c.to_owned())),
        ("run.state", s(|b, c| b.run.state = c.to_owned())),
        (
            "run.end_reason",
            s(|b, c| b.run.end_reason = Some(c.to_owned())),
        ),
        (
            "run.incomplete",
            s(|b, c| {
                b.run.complete = false;
                b.run.incomplete = Some(c.to_owned());
            }),
        ),
        ("run.profile", s(|b, c| b.run.profile = c.to_owned())),
        ("run.checks", s(|b, c| b.run.checks.push(c.to_owned()))),
        ("run.classes", s(|b, c| b.run.classes.push(c.to_owned()))),
        ("run.methods", s(|b, c| b.run.methods = c.to_owned())),
        (
            "run.session",
            s(|b, c| b.run.session = Some(format!("token={c}"))),
        ),
        (
            "run.scope",
            s(|b, c| b.run.scope.push(format!("api.example.test key {c}"))),
        ),
        ("endpoints.key", s(|b, c| b.endpoints[0].key = c.to_owned())),
        (
            "endpoints.method",
            s(|b, c| b.endpoints[0].method = c.to_owned()),
        ),
        (
            "endpoints.origin",
            s(|b, c| b.endpoints[0].origin = format!("http://{c}@127.0.0.1:1")),
        ),
        (
            "endpoints.template",
            s(|b, c| b.endpoints[0].template = format!("/x?token={c}")),
        ),
        (
            "endpoints.checks",
            s(|b, c| b.endpoints[0].checks.push(c.to_owned())),
        ),
        (
            "endpoints.unfinished",
            s(|b, c| b.endpoints[0].unfinished.push(c.to_owned())),
        ),
        (
            "points.id",
            s(|b, c| b.endpoints[0].points[0].id = format!("p1:query:{c}")),
        ),
        (
            "points.checks",
            s(|b, c| b.endpoints[0].points[0].checks.push(c.to_owned())),
        ),
        (
            "points.unfinished",
            s(|b, c| b.endpoints[0].points[0].unfinished.push(c.to_owned())),
        ),
        (
            "findings.fingerprint",
            s(|b, c| b.findings[0].fingerprint = c.to_owned()),
        ),
        (
            "findings.check",
            s(|b, c| b.findings[0].check = c.to_owned()),
        ),
        (
            "findings.endpoint",
            s(|b, c| b.findings[0].endpoint = c.to_owned()),
        ),
        (
            "findings.point",
            s(|b, c| b.findings[0].point = Some(format!("p1:query:{c}"))),
        ),
        (
            "findings.title",
            s(|b, c| b.findings[0].title = format!("leaked {c}")),
        ),
    ]
}

/// The enum fields, edited in the file's text.
pub(super) fn every_enum(file: &str, canary: &str) -> Vec<String> {
    [
        "\"severity\":\"high\"",
        "\"confidence\":\"firm\"",
        "\"state\":\"open\"",
    ]
    .iter()
    .map(|from| {
        let key = from.split(':').next().unwrap_or_default();
        file.replacen(from, &format!("{key}:\"{canary}\""), 1)
    })
    .collect()
}

#[test]
fn a_canary_in_every_string_field_is_refused_or_masked() {
    let r = Redactor::standard();
    for canary in [AKIA, JWT] {
        for (field, edit) in every_field() {
            let file = file_of(built("main"), field, edit.as_ref(), canary);
            assert!(
                String::from_utf8_lossy(&file).contains(canary),
                "{field}: the canary is not in the file"
            );
            match read(&file, &Limits::DEFAULT).and_then(|b| b.seal(&r, &Limits::DEFAULT)) {
                Err(e) => assert!(!format!("{e} {e:?}").contains(canary), "{field}: {e}"),
                Ok(sealed) => {
                    let text = String::from_utf8_lossy(sealed.bytes()).into_owned();
                    assert!(!text.contains(canary), "{field}: {text}");
                    assert!(
                        !format!("{:?}", sealed.baseline()).contains(canary),
                        "{field}"
                    );
                }
            }
        }
        let text = String::from_utf8(built("main").to_bytes()).expect("utf-8");
        for file in every_enum(&text, canary) {
            assert!(file.contains(canary));
            let e = read(file.as_bytes(), &Limits::DEFAULT).expect_err("an enum is refused");
            assert!(!format!("{e} {e:?}").contains(canary), "{e}");
        }
    }
}

#[test]
fn a_refusal_names_a_place_and_never_the_files_text() {
    let good = String::from_utf8(built("main").to_bytes()).expect("utf-8");
    let cases = [
        format!(r#"{{"format":"teapot-baseline","version":1,"{AKIA}":0}}"#),
        good.replacen(
            "\"digest\":\"sha256:",
            &format!("\"digest\":\"sha256:{AKIA}"),
            1,
        ),
        // A key two levels down, and one three levels down.
        good.replacen("\"planned\":{", &format!("\"planned\":{{\"{AKIA}\":1,"), 1),
        good.replacen("\"id\":\"p1:", &format!("\"{AKIA}\":[],\"id\":\"p1:"), 1),
        // An enum value; a check ID; a repeat; a shape key.
        good.replacen(
            "\"severity\":\"high\"",
            &format!("\"severity\":\"{AKIA}\""),
            1,
        ),
        good.replacen(
            "\"checks\":[\"lab.gated\"",
            &format!("\"checks\":[\"{AKIA}\",\"lab.gated\""),
            1,
        ),
        good.replacen(
            "\"scope\":[\"127.0.0.1\"]",
            &format!("\"scope\":[\"{AKIA}\",\"{AKIA}\"]"),
            1,
        ),
        good.replacen(SHAPE_B, &format!("s1-{AKIA}"), 1),
        good.replacen(
            "\"format\":\"teapot-baseline\"",
            &format!("\"format\":\"{AKIA}\""),
            1,
        ),
        good.replacen("\"version\":1", &format!("\"version\":\"{AKIA}\""), 1),
        format!("{{\"format\":\"teapot-baseline\",\"version\":1,\"name\":\"{AKIA}"),
        format!("{{\"format\":\"teapot-baseline\",\"{AKIA}\":1}}"),
    ];
    for (i, file) in cases.iter().enumerate() {
        assert!(file.contains(AKIA), "case {i} has no canary");
        let e = read(file.as_bytes(), &Limits::DEFAULT).expect_err("refused");
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(AKIA), "case {i}: {shown}");
        assert!(!shown.contains("AKIA"), "case {i}: {shown}");
    }
    let e = read(cases[0].as_bytes(), &Limits::DEFAULT).expect_err("refused");
    assert!(
        matches!(
            e,
            FileError::Malformed {
                problem: Problem::UnknownKey,
                byte: Some(_)
            }
        ),
        "{e}"
    );
    assert!(matches!(
        read(cases[2].as_bytes(), &Limits::DEFAULT),
        Err(FileError::Malformed {
            problem: Problem::Structure,
            byte: Some(_)
        })
    ));
}

/// `n` endpoints of `points` points each, valid and sealed by no one.
fn wide(n: u32, points: u32) -> RunBaseline {
    let mut b = built("main");
    b.findings.clear();
    b.endpoints = (0..n)
        .map(|i| Endpoint {
            key: format!("s1-{i:032x}"),
            method: "GET".to_owned(),
            origin: "http://127.0.0.1:8080".to_owned(),
            template: "/".to_owned(),
            points: (0..points)
                .map(|j| Point {
                    id: format!("p1:query:param{j:08}"),
                    ..Point::default()
                })
                .collect(),
            ..Endpoint::default()
        })
        .collect();
    b.digest = b.content_digest();
    b
}

#[test]
fn the_reviewers_wide_file_imports_and_its_export_reads_back() {
    // 25,000 endpoints of 20 points: 500,000 points, the limit (th-s3m6lg).
    let file = wide(25_000, 20).to_bytes();
    assert!(file.len() < Limits::DEFAULT.max_bytes, "{}", file.len());
    let read_in = read(&file, &Limits::DEFAULT).expect("imports");
    let sealed = read_in
        .seal(&Redactor::standard(), &Limits::DEFAULT)
        .expect("seals");
    assert!(sealed.bytes().len() <= Limits::DEFAULT.max_bytes);
    let again = read(sealed.bytes(), &Limits::DEFAULT).expect("its export reads back");
    assert_eq!(&again, sealed.baseline());
}

#[test]
fn a_baseline_whose_file_would_not_read_back_is_refused() {
    // Masking makes this template longer: the file read under a limit of
    // its own size would be over it once sealed.
    let mut b = wide(2, 1);
    b.endpoints[0].template = "/x?password=a".to_owned();
    b.digest = b.content_digest();
    let file = b.to_bytes();
    let mut l = Limits::DEFAULT;
    l.max_bytes = file.len();
    let read_in = read(&file, &l).expect("reads under its own size");
    let err = read_in
        .seal(&Redactor::standard(), &l)
        .expect_err("refused");
    assert!(
        matches!(&err, FileError::WouldNotReload(inner) if **inner == FileError::TooLarge { limit: l.max_bytes }),
        "{err:?}"
    );
}

// ---- The published schema says what the reader takes (bn-1wmp) ---------------------

fn schema_json() -> serde_json::Value {
    serde_json::to_value(file_schema()).expect("a schema is JSON")
}

/// The whole schema of the file, so a change to what a field may be is seen
/// in review. `tests/cli/m6_5_baselines.rs` holds it to the reader.
#[test]
fn the_file_schema_is_pinned() {
    insta::assert_json_snapshot!("file_schema", schema_json());
}

/// `checks_partial` may be absent (an older file) and is a boolean when it is
/// there; the reader refuses `null`, so the schema does not offer it.
#[test]
fn the_schema_of_checks_partial_is_an_optional_boolean_and_not_nullable() {
    let schema = schema_json();
    let run = &schema["$defs"]["Run"];
    assert_eq!(
        run["properties"]["checks_partial"]["type"], "boolean",
        "{run:#}"
    );
    assert!(run["properties"]["checks_partial"]["anyOf"].is_null());
    let required = run["required"].as_array().expect("required keys");
    assert!(
        !required.iter().any(|k| k == "checks_partial"),
        "an older file has no checks_partial: {required:?}"
    );
}

/// The file the schema's own constants name: `format` and `version`.
#[test]
fn the_schema_names_the_format_and_version_the_reader_takes() {
    let schema = schema_json();
    assert_eq!(schema["properties"]["format"]["const"], FORMAT);
    assert_eq!(schema["properties"]["version"]["const"], VERSION);
    assert_eq!(schema["additionalProperties"], false);
}

#[test]
fn a_null_checks_partial_is_refused_and_an_absent_one_is_not() {
    let b = built("main");
    let file = String::from_utf8(b.to_bytes()).expect("utf-8");
    assert!(file.contains("\"checks_partial\":false"), "{file}");
    let nulled = file.replacen("\"checks_partial\":false", "\"checks_partial\":null", 1);
    let err = read(nulled.as_bytes(), &Limits::DEFAULT).expect_err("null is refused");
    assert!(
        matches!(
            err,
            FileError::Malformed {
                problem: Problem::Structure,
                ..
            }
        ),
        "{err:?}"
    );
    // Absent: read as unknown, and the digest of the content changes with
    // the key, so the reader gets as far as the digest.
    let absent = file.replacen("\"checks_partial\":false,", "", 1);
    assert!(!absent.contains("checks_partial"));
    assert_eq!(
        read(absent.as_bytes(), &Limits::DEFAULT).expect_err("digest"),
        FileError::DigestMismatch
    );
}
