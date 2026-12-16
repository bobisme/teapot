//! The grammar's tests: the CLI's and the `:` line's parser tests, on the one
//! parser they now share.

use serde_json::json;

use super::*;

/// The public commands and the debug ones, as the CLI's debug build has them.
fn catalog() -> Catalog {
    Catalog::new(
        crate::commands::all().expect("valid"),
        crate::commands::debug::all().expect("valid"),
    )
    .expect("builds")
}

fn texts(line: &str) -> Vec<String> {
    split(line)
        .expect("splits")
        .into_iter()
        .map(|w| w.text)
        .collect()
}

/// `line` parsed with the globals applied.
fn parse(c: &Catalog, line: &str) -> Result<(String, Value), LineError> {
    let mut p = c.parse_line(line)?;
    p.apply_globals()?;
    Ok((p.info.name().to_owned(), p.args))
}

#[test]
fn words_split_like_a_shell() {
    assert_eq!(texts("  a  b "), ["a", "b"]);
    assert_eq!(
        texts(r#"a 'b c' "d \"e\" \x" f\ g"#),
        ["a", "b c", r#"d "e" \x"#, "f g"]
    );
    assert_eq!(texts("x'y'z"), ["xyz"]);
    let error = split("a 'b").expect_err("open quote");
    assert_eq!(
        (error.kind, error.span),
        (LineErrorKind::Unclosed('\''), 2..4)
    );
    assert_eq!(split("").expect("empty").len(), 0);
    // The one quoting rule (`shell::word`) is read back by the `:` line.
    for word in [
        "", "a b", "it's", r#"x"y\z"#, "plain", "a;id", "$(id)", "a\nb", "'", "\\", "=x", "a\\'b",
    ] {
        assert_eq!(texts(&crate::shell::word(word)), [word], "{word:?}");
    }
}

#[test]
fn argv_words_have_spans_as_if_joined() {
    let words = Word::from_args(&["flows", "list", "-n", "5"]);
    let spans: Vec<Range<usize>> = words.iter().map(|w| w.span.clone()).collect();
    assert_eq!(spans, [0..5, 6..10, 11..13, 14..15]);
}

#[test]
fn arguments_become_the_registry_object() {
    let c = catalog();
    let p = c
        .parse_line("debug echo a b --fail gate --level 2 --one")
        .expect("parses");
    assert_eq!(p.info.name(), "debug.echo");
    assert_eq!(
        p.args,
        json!({"text": ["a", "b"], "fail": "gate", "level": 2, "one": true})
    );
}

#[test]
fn absent_arguments_are_left_out() {
    let c = catalog();
    assert_eq!(c.parse_line("debug echo").expect("parses").args, json!({}));
}

#[test]
fn dry_run_maps_onto_the_argument() {
    let c = catalog();
    let (_, args) = parse(&c, "debug echo x --dry-run").expect("parses");
    assert_eq!(args["dry_run"], json!(true));
}

#[test]
fn engine_start_flags_are_refused_where_not_taken() {
    let c = catalog();
    let e = parse(&c, "debug echo --pass p.toml").expect_err("refused");
    assert_eq!(
        e.kind,
        LineErrorKind::EngineFlag {
            flag: "--pass".into(),
            arg: "pass",
            command: "debug echo".into()
        }
    );
    assert_eq!(e.span, 11..24, "the flag and its value");
    let e = parse(&c, "debug echo --no-enforce").expect_err("refused");
    assert!(
        matches!(&e.kind, LineErrorKind::EngineFlag { flag, arg: "enforce", .. } if flag == "--no-enforce"),
        "{e:?}"
    );
    // Where they are taken, the global fills the argument.
    let (name, args) = parse(&c, "proxy start --pass p.toml --no-enforce").expect("taken");
    assert_eq!(name, "proxy.start");
    assert_eq!(args["pass"], json!("p.toml"));
    assert_eq!(args["enforce"], json!(false));
}

#[test]
fn global_flags_go_anywhere_before_dashes() {
    let c = catalog();
    let p = c
        .parse_line("--json flows --fields id,host list -n 5 --quiet --project=p --fields status")
        .expect("parses");
    assert_eq!(p.info.name(), "flows.list");
    assert_eq!(p.args, json!({"limit": 5}));
    let g = &p.globals;
    assert!(g.json && g.quiet && !g.yes);
    assert_eq!(g.fields, ["id", "host", "status"]);
    assert_eq!(g.project.as_deref(), Some("p"));
    assert_eq!(g.span("project"), Some(48..59));
    // As clap reads them across levels: twice is fine, --json wins.
    let p = c
        .parse_line("--format text flows list --json --json --no-enforce --enforce")
        .expect("parses");
    assert!(p.globals.json);
    assert_eq!(p.globals.enforce, Some(true));
    let e = c.parse_line("flows list --format yaml").expect_err("bad");
    assert!(matches!(e.kind, LineErrorKind::BadValue { .. }), "{e:?}");
    let e = c.parse_line("flows list --project").expect_err("no value");
    assert_eq!(e.kind, LineErrorKind::MissingValue("--project".into()));
}

#[test]
fn trailing_takes_hyphen_words() {
    let c = catalog();
    let p = c
        .parse_line(r#"debug sibling -- sh -c "exit 2""#)
        .expect("parses");
    assert_eq!(p.args, json!({"command": ["sh", "-c", "exit 2"]}));
    // After the trailing argument starts, a global flag is one of its words.
    let p = c.parse_line("debug sibling sh --json").expect("parses");
    assert_eq!(p.args, json!({"command": ["sh", "--json"]}));
    assert!(!p.globals.json);
}

#[test]
fn short_flags_take_values_every_way() {
    let c = catalog();
    for line in [
        "flows list -n 5",
        "flows list -n5",
        "flows list -n=5",
        "flows list --limit=5",
    ] {
        let p = c.parse_line(line).expect(line);
        assert_eq!(p.args, json!({"limit": 5}), "{line}");
    }
    let e = c.parse_line("flows list -x").expect_err("unknown");
    assert!(
        matches!(&e.kind, LineErrorKind::UnknownFlag { flag, .. } if flag == "-x"),
        "{e:?}"
    );
}

#[test]
fn invalid_values_are_refused_with_the_reason() {
    let c = catalog();
    let e = c
        .parse_line("debug echo --level two")
        .expect_err("rejected");
    assert!(matches!(e.kind, LineErrorKind::BadValue { .. }), "{e}");
    assert_eq!(e.span, 19..22);
    let e = c
        .parse_line("debug echo --fail nope")
        .expect_err("rejected");
    assert!(e.to_string().contains("is not one of"), "{e}");
    let e = c.parse_line("debug echo --level").expect_err("no value");
    assert_eq!(e.kind, LineErrorKind::MissingValue("--level".into()));
    let e = c
        .parse_line("debug echo --level 1 --level 2")
        .expect_err("twice");
    assert_eq!(e.kind, LineErrorKind::Repeated("--level".into()));
    let e = c.parse_line("debug echo --one=yes").expect_err("switch");
    assert!(matches!(e.kind, LineErrorKind::BadValue { .. }), "{e}");
}

#[test]
fn suggestions_for_nouns_and_verbs() {
    let c = catalog();
    assert_eq!(c.suggest(&["echo", "debug"]), ["debug echo"]);
    assert_eq!(c.suggest(&["echo"]), ["debug echo"]);
    assert_eq!(c.suggest(&["debug", "ecko"]), ["debug echo"]);
    assert_eq!(c.suggest(&["debgu", "echo"]), ["debug"]);
    assert_eq!(c.suggest(&["debug", "echo", "x"]), Vec::<String>::new());
}

#[test]
fn unknown_commands_and_flags_say_the_nearest() {
    let c = catalog();
    let e = c.parse_line("flows lst status:5xx").expect_err("unknown");
    assert_eq!(e.kind, LineErrorKind::UnknownCommand("flows lst".into()));
    assert_eq!(e.span, 6..9);
    assert_eq!(e.help.as_deref(), Some("did you mean `flows list`?"));
    let e = c
        .parse_line("debug echo --levle 2")
        .expect_err("unknown flag");
    assert_eq!(e.help.as_deref(), Some("did you mean --level?"));
    let e = c.parse_line("flows").expect_err("no verb");
    assert!(matches!(e.kind, LineErrorKind::MissingVerb { .. }), "{e}");
    assert!(e.to_string().contains("list"), "{e}");
    let e = c.parse_line("stop now").expect_err("extra");
    assert_eq!(e.kind, LineErrorKind::Extra("now".into()));
    assert_eq!(
        nearest_flag(c.get("debug.echo"), "--levle=2").as_deref(),
        Some("--level")
    );
    assert_eq!(nearest_flag(None, "--jsno").as_deref(), Some("--json"));
}

#[test]
fn real_commands_parse_as_on_the_shell() {
    let c = catalog();
    let p = c
        .parse_line("flows list host:api status:5xx -n 5")
        .expect("parses");
    assert_eq!(p.info.name(), "flows.list");
    assert_eq!(
        p.args,
        json!({"filter": ["host:api", "status:5xx"], "limit": 5})
    );
    let p = c.parse_line("flows tag @sel todo later").expect("parses");
    assert_eq!(p.args, json!({"target": "@sel", "tags": ["todo", "later"]}));
    let p = c
        .parse_line("config set log.level warn --json")
        .expect("parses");
    assert_eq!(p.args, json!({"key": "log.level", "value": "warn"}));
    assert!(p.globals.json);
    let e = c.parse_line("config set log.level").expect_err("missing");
    assert_eq!(e.kind, LineErrorKind::Missing("<VALUE>".into()));
}

#[test]
fn declarations_that_collide_are_refused() {
    let echo = CommandInfo::of::<crate::commands::debug::Echo>().expect("valid");
    assert_eq!(
        Catalog::new(vec![echo.clone()], vec![echo])
            .expect_err("twice")
            .to_string(),
        "command debug.echo is listed twice"
    );
}

#[test]
fn the_command_in_a_line_and_the_usage() {
    let c = catalog();
    let info = c.command_in("flows list host:a").expect("named");
    assert_eq!(info.name(), "flows.list");
    assert!(
        usage(info).starts_with("flows list [FILTER]..."),
        "{}",
        usage(info)
    );
    assert!(c.command_in("flows").is_none());
    assert!(c.command_in("nope").is_none());
    assert_eq!(c.path_of(&["flows", "list", "x"]), ["flows", "list"]);
}

#[test]
fn the_cursor_names_what_comes_next() {
    let c = catalog();
    let at = |line: &str| c.cursor(line, line.len(), false).expect("a cursor");
    let k = at("flo");
    assert!(k.at_command && k.path.is_empty() && k.word == "flo");
    assert_eq!(k.replace, 0..3);
    let k = at("flows list --li");
    assert!(matches!(k.slot, Some(Slot::Flag(ref given)) if given.is_empty()));
    let k = at("flows list -n ");
    assert!(matches!(k.slot, Some(Slot::Value(spec)) if spec.name == "limit"));
    let k = at("flows show ");
    assert!(
        matches!(k.slot, Some(Slot::Positional(spec)) if spec.name == "flow"),
        "{k:?}"
    );
    // A global's value is no positional.
    let k = at("flows tag --format ");
    assert_eq!(k.slot, None);
    let k = at("flows tag --format text ");
    assert!(
        matches!(k.slot, Some(Slot::Positional(spec)) if spec.name == "target"),
        "{k:?}"
    );
    assert!(
        c.cursor("flows list 'sta", 14, false).is_none(),
        "inside quotes"
    );
}

#[test]
fn hostile_lines_do_not_panic() {
    let c = catalog();
    for line in [
        "\"",
        "'",
        "\\",
        "-",
        "--",
        "--=",
        "-=",
        "flows list --=x",
        "é ü",
        "flows list -é",
        "flows list -né",
        "debug echo -",
        "--json",
        "--format",
        "--fields ,,,",
    ] {
        let _ = c.parse_line(line);
        for i in 0..=line.len() {
            let _ = c.cursor(line, i, true);
        }
    }
}

proptest::proptest! {
    #[test]
    fn any_line_parses_or_fails_without_panicking(line in "\\PC{0,40}") {
        // bn-2358: one catalog for every case (it is plain data, parsing
        // only reads it); built per case it was most of the test's time.
        static CATALOG: std::sync::LazyLock<Catalog> = std::sync::LazyLock::new(catalog);
        let c = &*CATALOG;
        if let Err(e) = c.parse_line(&line) {
            proptest::prop_assert!(e.span.start <= e.span.end && e.span.end <= line.len(), "{e:?}");
        }
        let _ = c.cursor(&line, line.len(), true);
    }
}

/// bn-13yf: a line error repeats a typed value as an error message records
/// it (no URL user information, no secret-formatted value) in its fields and
/// in its text; the argument's name is kept.
#[test]
fn a_line_error_never_repeats_a_typed_credential() {
    let c = catalog();
    let url = "http://A13user:A13pass@h.test/?token=A13tok&ref=AKIA13YFARGVQ7Z3X9W2";
    let markers = ["A13user", "A13pass", "A13tok", "AKIA13YFARGVQ7Z3X9W2"];
    for line in [
        format!("flows list --limit {url}"),
        format!("flows list --format {url}"),
        format!("flows show 1 {url}"),
        format!("flows list --{url}"),
    ] {
        let e = c.parse_line(&line).expect_err("refused");
        let shown = format!("{e} {:?}", e.kind);
        for m in markers {
            assert!(!shown.contains(m), "{line}: {shown}");
        }
    }
    let e = c
        .parse_line(&format!("flows list --limit {url}"))
        .expect_err("refused");
    assert!(
        matches!(&e.kind, LineErrorKind::BadValue { name, .. } if name == "--limit"),
        "{e:?}"
    );
    assert!(e.to_string().contains("is not a whole number"), "{e}");
    // A struct literal made elsewhere (the TUI's own refusals) is recorded
    // when it is shown.
    let made = LineError {
        kind: LineErrorKind::NotHere(format!("cannot use {url}")),
        span: 0..1,
        help: None,
    };
    for m in markers {
        assert!(!made.to_string().contains(m), "{made}");
    }
}

/// bn-13yf: an extra word that is a credential header pair in any shape
/// (compact or pretty JSON, a space before the colon, single quotes, an
/// escaped quote, a quote never closed) with a Digest or `SigV4` value: the
/// line error keeps the scheme and withholds every parameter
/// (TESTMARKER-13yf-argv-header-pair).
#[test]
fn a_line_error_withholds_a_credential_header_pair_in_any_shape() {
    let c = catalog();
    let markers = ["L1u", "L2r", "L3n", "L4p", "L5k", "L6s"];
    for word in [
        r#"{"Authorization":"Digest username=\"L1u\", realm=\"L2r\", nonce=\"L3n\", response=\"L4p\""}"#,
        r#"{"Authorization" : "Digest username=L1u, realm=L2r, nonce=L3n, response=L4p"}"#,
        "{\n  \"Authorization\": \"AWS4-HMAC-SHA256 Credential=L5k/20261203/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=L6s\"\n}",
        "Authorization : Digest username=L1u, realm=L2r, nonce=L3n, response=L4p",
        "'Proxy-Authorization': 'AWS4-HMAC-SHA256 Credential=L5k/x, SignedHeaders=host, Signature=L6s'",
        r#"{"Authorization": "Digest realm=\"L2r\\\" nonce=L3n\", response=\"L4p\""}"#,
        r#"{"Authorization": "Digest username=L1u, realm=L2r, nonce=L3n, response=L4p"#,
    ] {
        let line = format!("flows show 1 {}", crate::shell::word(word));
        let e = c.parse_line(&line).expect_err("refused");
        assert!(matches!(e.kind, LineErrorKind::Extra(_)), "{line}: {e:?}");
        let shown = format!("{e} {:?}", e.kind);
        for m in markers {
            assert!(!shown.contains(m), "{line}: {shown}");
        }
        assert!(
            shown.contains("Authorization"),
            "the header is named: {shown}"
        );
    }
}

/// bn-13yf: an extra word whose header name is written with JSON escapes
/// (decoded, or failing closed), or a Digest answer with no header name at
/// all: the line error withholds every parameter
/// (TESTMARKER-13yf-argv-escaped-name).
#[test]
fn a_line_error_withholds_an_escaped_header_name_and_bare_digest_parameters() {
    let c = catalog();
    let markers = ["L1u", "L2r", "L3n", "L4p"];
    for word in [
        r#"{"Authorization" : "Digest username=L1u, realm=L2r, nonce=L3n, response=L4p"}"#,
        r#"{"AUTHORIZATION":"Digest username=L1u, realm=L2r, nonce=L3n, response=L4p"}"#,
        r#"{"Auth😀rization": "Digest username=L1u, realm=L2r, nonce=L3n, response=L4p"}"#,
        r#"{"Auth\qrization": "Digest username=L1u, realm=L2r, nonce=L3n, response=L4p"}"#,
        r#"Digest username="L1u", realm="L2r", nonce="L3n", response="L4p""#,
    ] {
        let line = format!("flows show 1 {}", crate::shell::word(word));
        let e = c.parse_line(&line).expect_err("refused");
        assert!(matches!(e.kind, LineErrorKind::Extra(_)), "{line}: {e:?}");
        let shown = format!("{e} {:?}", e.kind);
        for m in markers {
            assert!(!shown.contains(m), "{line}: {shown}");
        }
    }
}

/// bn-13yf round 8: a bare `name: value` of any sensitive name (one
/// predicate with `name=value` and quoted keys): the line error withholds the
/// value (TESTMARKER-13yf-argv-colon-name).
#[test]
fn a_line_error_withholds_a_bare_colon_pair_of_any_sensitive_name() {
    let c = catalog();
    for name in teapot_core::redact::sensitive_exact_names() {
        for word in [
            format!("{name}: L9val"),
            format!("{name}:L9val"),
            // `_csrf` with a dash would be a flag.
            format!("{}: L9val", name.trim_start_matches('_').replace('_', "-")),
        ] {
            let line = format!("flows show 1 {}", crate::shell::word(&word));
            let e = c.parse_line(&line).expect_err("refused");
            assert!(matches!(e.kind, LineErrorKind::Extra(_)), "{line}: {e:?}");
            let shown = format!("{e} {:?}", e.kind);
            assert!(!shown.contains("L9val"), "{line}: {shown}");
        }
    }
}

/// bn-13yf round 9: an extra word holding a quoted key with white space
/// across lines around its separator, or a key over the cap: the line error
/// withholds the value (TESTMARKER-13yf-argv-wide-key).
#[test]
fn a_line_error_withholds_a_key_across_lines_or_over_the_cap() {
    let c = catalog();
    let long_plain = "plain".repeat(60);
    for word in [
        "{\"password\"\n:\n\"L8val\"}".to_owned(),
        "{\"token\"\r\n:\r\n\"L8val\"}".to_owned(),
        "{\"password\"\t:\t\"L8val\"}".to_owned(),
        format!("{{\"password{}\": \"L8val\"}}", "x".repeat(300)),
        format!("{{\"{long_plain}\": \"L8val\"}}"),
    ] {
        let line = format!("flows show 1 {}", crate::shell::word(&word));
        let e = c.parse_line(&line).expect_err("refused");
        assert!(matches!(e.kind, LineErrorKind::Extra(_)), "{line}: {e:?}");
        let shown = format!("{e} {:?}", e.kind);
        assert!(!shown.contains("L8val"), "{line}: {shown}");
    }
}

/// bn-13yf round 10: an extra word holding a credential header whose value
/// goes on past a line break: the line error withholds it
/// (TESTMARKER-13yf-argv-header-continued).
#[test]
fn a_line_error_withholds_a_header_value_on_the_next_line() {
    let c = catalog();
    for word in [
        "Authorization: Bearer\nZ10tok",
        "Authorization: Bearer\r\nZ10tok",
        "Authorization: Bearer\n    Z10tok",
        "Authorization: Basic\nZ10tok",
        "Authorization: Basic\r\n\tZ10tok",
        "Proxy-Authorization: Bearer\nZ10tok",
        "Cookie:\nsid=Z10tok",
        "Authorization: Digest username=\"u\",\n  response=\"Z10tok\"",
    ] {
        let line = format!("flows show 1 {}", crate::shell::word(word));
        let e = c.parse_line(&line).expect_err("refused");
        let shown = format!("{e} {:?}", e.kind);
        assert!(!shown.contains("Z10tok"), "{line}: {shown}");
    }
}

/// bn-3jfd: a line error never repeats the secret of a `user:secret@host`
/// token (no scheme, `git` or proxy style, quoted, bracketed, after `=`)
/// typed as an extra word, and keeps a kept text (`user@host`, a time
/// before `@`); a refusal made elsewhere and shown is recorded the same way,
/// and a second showing changes nothing (the matrix:
/// `teapot_core::redact::scan::userinfo_cases`).
#[test]
fn a_line_error_never_repeats_a_userinfo_secret() {
    use teapot_core::redact::scan;
    let c = catalog();
    eprintln!("sample offset {}", scan::sample_offset());
    let parsed = scan::userinfo_failures(false, |text| {
        let line = format!("flows show 1 {}", crate::shell::word(text));
        let e = c.parse_line(&line).expect_err("refused");
        format!("{e} {:?}", e.kind)
    });
    let made = scan::userinfo_failures(true, |text| {
        LineError {
            kind: LineErrorKind::NotHere(text.to_owned()),
            span: 0..1,
            help: None,
        }
        .to_string()
    });
    assert!(
        parsed.is_empty() && made.is_empty(),
        "parsed: {}\n==\nmade: {}",
        parsed.report(),
        made.report()
    );
}

/// bn-3ih89: a bad value's error puts no colon after the name the user
/// typed, so a recorded message reads its reason as prose: under a
/// sensitive name (`--show-secret`, `<TOKEN>`) the reason is kept whole.
/// A reason quotes the value only for a typed flag (a number, a boolean,
/// a choice), and no typed flag has a name the recorder reads as
/// sensitive, so no value typed for a credential is quoted by one.
#[test]
fn a_bad_value_keeps_its_reason_when_recorded() {
    let record = teapot_core::redact::message_for_record;
    let c = catalog();
    for (line, reason) in [
        ("token crack --show-secret=yes x", "a switch takes none"),
        ("flows list --format yaml", "is not one of"),
        ("flows list --limit many", "is not a whole number"),
    ] {
        let e = c.parse_line(line).expect_err(line).to_string();
        assert!(e.contains(reason), "{line}: {e}");
        assert_eq!(record(&e), e, "{line}");
    }
    let sensitive = |name: &str| record(&format!("{name}: a b")) != format!("{name}: a b");
    assert!(sensitive("--show-secret") && sensitive("<TOKEN>"));
    let mut quoted = Vec::new();
    for info in crate::commands::all()
        .expect("valid")
        .iter()
        .chain(&crate::commands::debug::all().expect("valid"))
    {
        for arg in info.args() {
            let typed = !matches!(arg.value, ValueType::String) && arg.kind != ArgKind::Switch;
            if typed && sensitive(&flag_name(arg)) {
                quoted.push(format!("{} {}", info.name(), flag_name(arg)));
            }
        }
    }
    assert!(quoted.is_empty(), "{quoted:?}");
}
