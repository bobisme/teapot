use proptest::prelude::*;

use super::*;
use crate::filter::ast::{CmpOp, Compare, HasFlag, IsFlag, NoiseTerm, StatusTest};
use crate::filter::lexer::MAX_FILTER_LEN;

fn ok(src: &str) -> Expr {
    match parse(src) {
        Ok(f) => f
            .root
            .unwrap_or_else(|| panic!("`{src}` parsed to nothing")),
        Err(e) => panic!("`{src}` should parse:\n{}", e.render(src)),
    }
}

fn err(src: &str) -> ParseError {
    match parse(src) {
        Ok(f) => panic!("`{src}` should not parse, got {f:?}"),
        Err(e) => e,
    }
}

fn term(src: &str) -> Term {
    match ok(src).kind {
        ExprKind::Term(t) => t,
        other => panic!("`{src}` is not a single term: {other:?}"),
    }
}

/// Every example line of plan 6.4, one filter per entry.
const PLAN_EXAMPLES: &[&str] = &[
    "login",
    "host:api.example.com",
    "status:5xx",
    "status:>=400",
    "method:post",
    "path:/admin/*",
    "req.header:authorization",
    "req.header:content-type=json",
    r#"res.body:"stack trace""#,
    r"body~/user_id=\d+/",
    "type:json",
    "size:>1mb",
    "time:>2s",
    "is:intercepted",
    "is:replay",
    "has:finding",
    "tag:todo",
    "session:admin",
    "in:scope",
    "a b",
    "a or b",
    "-a",
    "not a",
    "(a or b) c",
    // The whole block of the plan, and the examples elsewhere in the plan.
    "host:api status:5xx",
    "in:scope method:post",
    "type:json",
    r#"status:200 res.body:"role":"admin""#,
    "-a b",
    "a and not b",
];

#[test]
fn every_plan_example_parses() {
    for src in PLAN_EXAMPLES {
        ok(src);
    }
}

#[test]
fn plan_example_lines_parse_together() {
    // The plan's example block puts several terms on one line.
    ok("type:json  size:>1mb  time:>2s");
    ok("is:intercepted  is:replay  has:finding  tag:todo  session:admin  in:scope");
    ok("status:5xx  status:>=400");
    ok("method:post  path:/admin/*");
    // The operator row: AND is a space or `and`, OR is `or`, NOT is `-` or `not`.
    ok("a b  and  a or b  or  -a  or  not a");
}

#[test]
fn protocol_accepts_only_the_three_fixed_labels() {
    use crate::flow::FlowProtocol;

    for (src, protocol) in [
        ("proto:h1", FlowProtocol::Http1),
        ("proto:H2", FlowProtocol::Http2),
        ("PROTO:ws", FlowProtocol::WebSocket),
    ] {
        assert_eq!(term(src), Term::Proto(protocol));
    }
    for src in ["proto:h3", "proto:h*", "proto:>h1", "proto:\"h2\u{1b}\""] {
        assert!(matches!(err(src).kind, ErrorKind::InvalidValue { .. }));
    }
    assert!(matches!(
        err("proto~/h.*/").kind,
        ErrorKind::RegexNotAllowed { .. }
    ));
}

#[test]
fn terms_have_the_right_types() {
    assert!(matches!(term("login"), Term::Text(t) if t.text == "login" && !t.phrase));
    assert!(matches!(term(r#""a b""#), Term::Text(t) if t.text == "a b" && t.phrase));
    assert!(matches!(
        term("status:5xx"),
        Term::Status(StatusTest::Class(5))
    ));
    assert!(matches!(
        term("status:404"),
        Term::Status(StatusTest::Exact(404))
    ));
    assert!(matches!(
        term("status:>=400"),
        Term::Status(StatusTest::Cmp(Compare {
            op: CmpOp::Ge,
            value: 400
        }))
    ));
    assert!(matches!(term("method:post"), Term::Method(m) if m == "POST"));
    assert!(
        matches!(term("size:>1mb"), Term::Size(s) if s.cmp.value == 1 << 20 && s.cmp.op == CmpOp::Gt && s.side == Side::Response)
    );
    assert!(matches!(term("req.size:0"), Term::Size(s) if s.side == Side::Request));
    assert!(matches!(term("time:>2s"), Term::Time(c) if c.value == 2_000_000));
    assert!(matches!(term("port:8443"), Term::Port(c) if c.value == 8443));
    assert!(matches!(term("is:replay"), Term::Is(IsFlag::Replay)));
    assert!(matches!(term("has:finding"), Term::Has(HasFlag::Finding)));
    assert!(matches!(term("is:refused"), Term::Is(IsFlag::Refused)));
    assert!(matches!(
        term("state:live"),
        Term::State(crate::flow::FlowState::Live)
    ));
    assert!(matches!(
        term("noise:telemetry"),
        Term::Noise(NoiseTerm::Class(crate::noise::NoiseClass::Telemetry))
    ));
    assert!(matches!(term("noise:any"), Term::Noise(NoiseTerm::Any)));
    assert!(parse("noise:loud").is_err());
    assert!(matches!(term("in:scope"), Term::InScope));
    assert!(matches!(term("tag:to*"), Term::Tag(p) if p.has_wildcards));
    assert!(matches!(term("session:admin"), Term::Session(p) if !p.has_wildcards));
    // `?` is an ordinary character: a URL with a query string types as is.
    assert!(
        matches!(term("url:example.com/a?x=1"), Term::Str(StrTerm { test: StrTest::Glob(p), .. }) if !p.has_wildcards && p.text == "example.com/a?x=1")
    );
    assert!(
        matches!(term("url:example.com/a?x=*"), Term::Str(StrTerm { test: StrTest::Glob(p), .. }) if p.has_wildcards)
    );
    assert!(matches!(
        term("host:api.example.com"),
        Term::Str(StrTerm {
            field: StrField::Host,
            test: StrTest::Glob(_)
        })
    ));
    assert!(matches!(
        term("req.header:authorization"),
        Term::Header(h) if h.side == Side::Request && h.name == "authorization" && h.value.is_none()
    ));
    assert!(matches!(
        term("header:Content-Type=json"),
        Term::Header(h) if h.side == Side::Either && h.name == "content-type" && h.value.as_deref() == Some("json")
    ));
    assert!(matches!(
        term(r#"res.body:"stack trace""#),
        Term::Body(BodyTerm { side: Side::Response, test: BodyTest::Contains(t) }) if t == "stack trace"
    ));
}

#[test]
fn regex_terms() {
    let Term::Body(b) = term(r"body~/user_id=\d+/") else {
        panic!("not a body term");
    };
    let BodyTest::Regex(re) = b.test else {
        panic!("not a regex");
    };
    assert_eq!(re.source, r"user_id=\d+");
    assert!(re.regex.is_match("x user_id=42"));
    let Term::Str(s) = term("host~/^API/i") else {
        panic!("not a str term");
    };
    let StrTest::Regex(re) = s.test else {
        panic!("not a regex");
    };
    assert!(re.case_insensitive && re.regex.is_match("api.example.com"));
    // A slash inside the regex, escaped.
    ok(r"path~/^\/a\/b/");
}

#[test]
fn boolean_structure() {
    // Implicit AND binds tighter than `or`.
    let e = ok("a b or c");
    let ExprKind::Or(items) = e.kind else {
        panic!("expected or");
    };
    assert!(matches!(items[0].kind, ExprKind::And(_)));
    assert!(matches!(items[1].kind, ExprKind::Term(_)));
    // Parentheses override.
    let ExprKind::And(items) = ok("(a or b) c").kind else {
        panic!("expected and");
    };
    assert!(matches!(items[0].kind, ExprKind::Or(_)));
    // `-` and `not` build the same node.
    assert!(matches!(ok("-a").kind, ExprKind::Not(_)));
    assert!(matches!(ok("not  a").kind, ExprKind::Not(_)));
    assert!(
        matches!(ok("NOT not a").kind, ExprKind::Not(inner) if matches!(inner.kind, ExprKind::Not(_)))
    );
    // Explicit `and`, any case.
    assert!(matches!(ok("a AND b").kind, ExprKind::And(v) if v.len() == 2));
    assert!(matches!(ok("a Or b OR c").kind, ExprKind::Or(v) if v.len() == 3));
    // `-` binds to the term after it only.
    let ExprKind::And(items) = ok("-a b").kind else {
        panic!("expected and");
    };
    assert!(matches!(items[0].kind, ExprKind::Not(_)));
    // Quoted operators are words.
    assert!(matches!(term(r#""or""#), Term::Text(_)));
    // Empty means everything.
    assert!(parse("").is_ok_and(|f| f.root.is_none()));
    assert!(parse("  \t ").is_ok_and(|f| f.root.is_none()));
}

#[test]
fn spans_cover_the_source_text() {
    let src = "host:api  or  -status:5xx";
    let e = ok(src);
    assert_eq!(e.span.slice(src), src);
    let ExprKind::Or(items) = e.kind else {
        panic!("expected or");
    };
    assert_eq!(items[0].span.slice(src), "host:api");
    assert_eq!(items[1].span.slice(src), "-status:5xx");
    let src = "(a b)";
    assert_eq!(ok(src).span.slice(src), "(a b)");
}

#[test]
fn urls_and_odd_words_are_text_not_fields() {
    assert!(
        matches!(term("https://example.com/x?y=1"), Term::Text(t) if t.text == "https://example.com/x?y=1")
    );
    assert!(matches!(term("a-b"), Term::Text(_)));
    assert!(matches!(term(r#"x"a b"y"#), Term::Text(t) if t.text == "xa by"));
    assert!(matches!(term(r#""say \"hi\"""#), Term::Text(t) if t.text == r#"say "hi""#));
    assert!(matches!(term(r"localhost"), Term::Text(_)));
}

#[test]
fn unknown_field_suggests_the_nearest() {
    let src = "hots:example.com";
    let e = err(src);
    assert_eq!(e.span.slice(src), "hots");
    assert_eq!(e.kind.suggestion(), Some("host"));
    let text = e.render(src);
    assert_eq!(
        text,
        "error: unknown field `hots`\n  |\n1 | hots:example.com\n  | ^^^^\n  = help: did you mean `host`? To search for the text itself, put it in quotes\n"
    );
    assert_eq!(err("stauts:5xx").kind.suggestion(), Some("status"));
    assert_eq!(err("req.hedaer:x").kind.suggestion(), Some("req.header"));
    assert_eq!(err("Methd:get").kind.suggestion(), Some("method"));
    assert_eq!(err("qqqqqqq:x").kind.suggestion(), None);
    assert!(
        err("qqqqqqq:x")
            .kind
            .help()
            .is_some_and(|h| h.contains("fields are:"))
    );
}

#[test]
fn invalid_values_say_what_is_expected() {
    let e = err("status:abc");
    assert!(matches!(&e.kind, ErrorKind::InvalidValue { field, .. } if field == "status"));
    assert_eq!(e.span, Span::new(7, 10));
    let e = err("is:intercepted a is:interceptd");
    assert_eq!(e.kind.suggestion(), Some("intercepted"));
    assert_eq!(err("has:findings").kind.suggestion(), Some("finding"));
    assert!(matches!(
        err("in:everything").kind,
        ErrorKind::InvalidValue { .. }
    ));
    assert!(matches!(err("time:5").kind, ErrorKind::InvalidValue { .. }));
    assert!(matches!(
        err("size:big").kind,
        ErrorKind::InvalidValue { .. }
    ));
    assert!(matches!(
        err("port:99999").kind,
        ErrorKind::InvalidValue { .. }
    ));
    assert!(matches!(
        err("method:p(st").kind,
        ErrorKind::UnclosedParen | ErrorKind::InvalidValue { .. }
    ));
    assert!(matches!(
        err("method:p/st").kind,
        ErrorKind::InvalidValue { .. }
    ));
    assert!(matches!(
        err("host~foo").kind,
        ErrorKind::InvalidValue { .. }
    ));
    assert!(matches!(
        err("status~/5../").kind,
        ErrorKind::RegexNotAllowed { .. }
    ));
}

#[test]
fn structural_errors_point_at_the_token() {
    let e = err("a or");
    assert_eq!(e.span, Span::new(4, 4));
    assert!(matches!(e.kind, ErrorKind::Expected { .. }));
    let e = err("or a");
    assert_eq!(e.span, Span::new(0, 2));
    let e = err("a )");
    assert_eq!(e.kind, ErrorKind::UnmatchedClose);
    assert_eq!(e.span, Span::new(2, 3));
    let e = err("(a b");
    assert_eq!(e.kind, ErrorKind::UnclosedParen);
    assert_eq!(e.span, Span::new(0, 1));
    assert!(matches!(err("host:").kind, ErrorKind::MissingValue { .. }));
    assert!(matches!(
        err("host: api").kind,
        ErrorKind::MissingValue { .. }
    ));
    assert!(matches!(
        err("(host:)").kind,
        ErrorKind::MissingValue { .. }
    ));
    assert!(matches!(err("-").kind, ErrorKind::Expected { .. }));
    assert!(matches!(err("not").kind, ErrorKind::Expected { .. }));
    assert!(matches!(err("()").kind, ErrorKind::Expected { .. }));
    assert!(matches!(err("a or or b").kind, ErrorKind::Expected { .. }));
    assert_eq!(err("\"abc").kind, ErrorKind::UnterminatedQuote);
    assert_eq!(err("body~/abc").kind, ErrorKind::UnterminatedRegex);
    assert!(matches!(
        err("body~/a/g").kind,
        ErrorKind::UnknownRegexFlag { .. }
    ));
    assert!(matches!(
        err("body~/(/").kind,
        ErrorKind::InvalidRegex { .. }
    ));
}

#[test]
fn render_puts_the_caret_under_the_token() {
    let src = "host:a (status:5xx";
    let text = err(src).render(src);
    assert_eq!(
        text,
        "error: this `(` is never closed\n  |\n1 | host:a (status:5xx\n  |        ^\n  = help: add a `)` at the end\n"
    );
}

#[test]
fn json_report() {
    let src = "hots:x";
    let report = err(src).report(src);
    let json = serde_json::to_value(&report).unwrap_or_default();
    assert_eq!(json["code"], "unknown_field");
    assert_eq!(json["span"]["start"], 0);
    assert_eq!(json["span"]["end"], 4);
    assert_eq!(json["line"], 1);
    assert_eq!(json["column"], 1);
    assert_eq!(json["text"], "hots");
    assert_eq!(json["suggestion"], "host");
    assert!(
        json["expected"]
            .as_str()
            .is_some_and(|s| s.contains("status"))
    );
}

#[test]
fn hostile_input_is_bounded() {
    // Nesting.
    let deep = format!("{}a{}", "(".repeat(5_000), ")".repeat(5_000));
    assert!(matches!(err(&deep).kind, ErrorKind::TooDeep { .. }));
    let nots = format!("{}a", "not ".repeat(3_000));
    assert!(matches!(err(&nots).kind, ErrorKind::TooDeep { .. }));
    let minuses = format!("{}a", "-".repeat(10_000));
    assert!(matches!(err(&minuses).kind, ErrorKind::TooDeep { .. }));
    // Right at the limit still parses.
    let at_limit = format!("{}a{}", "(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
    ok(&at_limit);
    // Length.
    let long = "a ".repeat(MAX_FILTER_LEN);
    assert!(matches!(err(&long).kind, ErrorKind::TooLong { .. }));
    let report = err(&long).report(&long);
    assert_eq!(report.code, "too_long");
    // Regex size.
    let big = format!("body~/{}/", "a".repeat(MAX_REGEX_LEN + 1));
    assert!(matches!(err(&big).kind, ErrorKind::RegexTooLarge { .. }));
    let blowup = "body~/(\\w{100}){100}/";
    assert!(matches!(err(blowup).kind, ErrorKind::RegexTooLarge { .. }));
    let nested = format!("body~/{}a{}/", "(".repeat(500), ")".repeat(500));
    assert!(matches!(err(&nested).kind, ErrorKind::InvalidRegex { .. }));
    // Wide, flat filters are fine.
    ok(&format!("{}b", "a or ".repeat(2000)));
}

#[test]
fn control_and_multibyte_input() {
    for src in [
        "\0",
        "é:x",
        "\u{feff}a",
        "host:é",
        "a\u{2028}b",
        "日本語:語",
        "~",
        ":",
        "~/x/",
        "-:",
        "(-(-",
    ] {
        let _ = parse(src).map_err(|e| (e.render(src), e.report(src)));
    }
}

const ALPHABET: &[&str] = &[
    "a", "b", "host", "status", "body", "is", "has", "in", "scope", ":", "~", "/", "\"", "\\", "(",
    ")", "-", " ", "or", "not", "and", ">=", "5xx", "1mb", "2s", "é", "*", "?", "=", "\n", "\0",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn never_panics_on_any_string(s in "\\PC{0,200}") {
        let _ = parse(&s).map_err(|e| (e.render(&s), e.report(&s)));
    }

    #[test]
    fn never_panics_on_any_bytes_as_lossy_text(b in proptest::collection::vec(any::<u8>(), 0..200)) {
        let s = String::from_utf8_lossy(&b);
        let _ = parse(&s).map_err(|e| (e.render(&s), e.report(&s)));
    }

    #[test]
    fn never_panics_on_filter_shaped_strings(parts in proptest::collection::vec(proptest::sample::select(ALPHABET), 0..60)) {
        let s: String = parts.concat();
        match parse(&s) {
            Ok(f) => {
                if let Some(root) = &f.root {
                    prop_assert!(root.span.end <= s.len());
                    prop_assert!(s.get(root.span.start..root.span.end).is_some());
                }
            }
            Err(e) => {
                prop_assert!(e.span.start <= e.span.end);
                prop_assert!(e.span.end <= s.len());
                let rendered = e.render(&s);
                prop_assert!(rendered.starts_with("error: "));
            }
        }
    }
}
