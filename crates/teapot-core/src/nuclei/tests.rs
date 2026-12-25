//! Templates written for these tests; none is from a public collection.

use super::expr::{FUNCTIONS, Signs};
use super::*;

/// A whole template, with every construct teapot takes.
const WHOLE: &str = r#"
id: Whole_Template-1
info:
  name: Everything that is taken
  author: teapot
  severity: High
  tags: Exposure, config ,, lab
  metadata:
    max-request: 6
variables:
  num: "{{rand_int(100, 999)}}"
flow: http(1) && (http(2) || !http(1))
http:
  - method: post
    path:
      - "{{BaseURL}}/login?u={{user}}"
      - "{{RootURL}}"
      - "{{Scheme}}://{{Host}}:{{Port}}/a"
    headers:
      X-Test: "{{md5({{num}})}}"
      Host: "{{Hostname}}"
    body: "p={{pass-word}}&u=§user§"
    attack: pitchfork
    payloads:
      user:
        - admin
        - 1.10
      pass-word: helpers/words.txt
    host-redirects: true
    max-redirects: 2
    threads: 5
    max-size: 1000
    cookie-reuse: true
    stop-at-first-match: true
    matchers-condition: and
    matchers:
      - type: status
        status: [200, 302]
      - type: word
        part: header
        words: ["{{7*7}}", 'x"{{to_lower("{{randstr}}")}}"']
        condition: and
        case-insensitive: true
      - type: regex
        regex: ['(?i)v([0-9.]+)', '{{randstr}}\d{1,3}']
        negative: true
      - type: size
        size: [12]
        internal: true
      - type: binary
        binary: ["504B 0304"]
      - type: dsl
        name: both
        dsl:
          - 'status_code_1 == 200 && contains(tolower(body_2), "{{num}}") || !(len(body) > 10 + 2 * 3)'
    extractors:
      - type: regex
        name: token
        internal: true
        group: 1
        regex: ['token="(.*?)"']
      - type: kval
        kval: [set_cookie]
      - type: json
        json: ['.data[0]."a-b"[]', '.', '.[]', '.["x"].y?']
      - type: dsl
        dsl: ['compare_versions(v, "< 2.0")']
  - raw:
      - |
        GET /me HTTP/1.1
        Host: {{Hostname}}
        X-Token: {{token}}

        Host: evil.example
      - "HEAD {{path}} HTTP/1.1\r\nHost: {{Hostname}}:{{Port}}\r\n\r\n"
    payloads:
      path: |
        /a
        /b
    disable-cookie: true
    matchers:
      - type: word
        part: interactsh_protocol
        words: [dns]
"#;

fn taken(text: &str) -> Template {
    let judged = judge(text.as_bytes());
    judged.template.unwrap_or_else(|why| panic!("{why:?}"))
}

fn refused(text: &str) -> Reason {
    match judge(text.as_bytes()).template {
        Ok(_) => panic!("taken:\n{text}"),
        Err(reason) => reason,
    }
}

/// A small template whose request block has `more`, on lines of its own.
fn with(more: &str) -> String {
    let path = if more.contains("path: [") {
        "name: b"
    } else {
        "path: ['{{BaseURL}}/']"
    };
    let more = more.replace('\n', "\n    ");
    format!("id: a\ninfo:\n  name: A\nhttp:\n  - {path}\n    {more}\n")
}

/// The same with this matcher or extractor list instead.
fn raw(request: &str) -> String {
    let request = request.replace('\n', "\n        ");
    format!("id: a\ninfo:\n  name: A\nhttp:\n  - raw:\n      - |\n        {request}\n")
}

#[test]
fn a_template_with_everything_teapot_takes_is_read_whole() {
    let judged = judge(WHOLE.as_bytes());
    let info = judged.info.as_ref().expect("info");
    assert_eq!(info.id, "Whole_Template-1");
    assert_eq!(info.check_id(), "nuclei.whole-template-1");
    assert_eq!(info.severity, Severity::High);
    assert_eq!(info.tags, ["exposure", "config", "lab"]);

    let template = taken(WHOLE);
    assert!(template.oob && template.changes_state());
    assert_eq!(template.requests(), 5);
    assert_eq!(
        template.payload_files().collect::<Vec<_>>(),
        ["helpers/words.txt"]
    );
    let [first, second] = &template.blocks[..] else {
        panic!("two blocks");
    };
    assert_eq!(first.attack, Some(Attack::Pitchfork));
    assert_eq!(first.redirects, Redirects::SameHost);
    assert_eq!((first.max_redirects, first.max_size), (Some(2), Some(1000)));
    assert!(first.all_matchers && first.stop_at_first_match && first.cookies);
    assert!(!second.cookies && !second.all_matchers);
    let methods = |block: &Block| -> Vec<String> {
        let all = block.requests.iter();
        all.map(|request| request.method.clone()).collect()
    };
    assert_eq!(methods(first), ["POST", "POST", "POST"]);
    assert_eq!(methods(second), ["GET", "HEAD"]);

    let plain = |text: &str| Part::Plain(text.to_owned());
    let name = |name: &str| Part::Filled(Expr::Name(name.to_owned()));
    let (headers, body) = (&first.headers, &first.body);
    let url = Text(vec![name("RootURL")]);
    assert_eq!(first.requests[1].form, Form::Path(url));
    assert_eq!(
        body.as_ref().expect("a body").0,
        [plain("p="), name("pass-word"), plain("&u="), name("user")]
    );
    let md5 = &headers.iter().find(|(name, _)| name == "X-Test");
    assert_eq!(
        md5.expect("the header").1.0,
        [Part::Filled(Expr::Call(
            "md5",
            vec![Expr::Name("num".to_owned())]
        ))]
    );
    // As it was written, not as a number.
    let user = first.payloads.iter().find(|(name, _)| name == "user");
    assert_eq!(
        user.expect("the payload").1,
        Payloads::List(vec![Text(vec![plain("admin")]), Text(vec![plain("1.10")])])
    );
    assert_eq!(
        second.payloads[0].1,
        Payloads::List(vec![Text(vec![plain("/a")]), Text(vec![plain("/b")])])
    );

    let tests: Vec<&Test> = first.matchers.iter().map(|one| &one.test).collect();
    assert_eq!(tests[0], &Test::Status(vec![200, 302]));
    let Test::Word(words) = tests[1] else {
        panic!("words");
    };
    assert_eq!(words[0].0, [plain("{{7*7}}")], "nothing to fill in");
    let randstr = Expr::Text(Text(vec![name("randstr")]));
    let lower = Part::Filled(Expr::Call("tolower", vec![randstr]));
    assert_eq!(words[1].0, [plain("x\""), lower, plain("\"")]);
    assert_eq!(tests[3], &Test::Size(vec![12]));
    assert_eq!(tests[4], &Test::Binary(vec![b"PK\x03\x04".to_vec()]));
    let [_, word, regex, size, _, dsl] = &first.matchers[..] else {
        panic!("six matchers");
    };
    assert!(word.all && word.any_case && word.part == "header");
    assert!(regex.negative && !regex.all && regex.part == "body");
    assert!(size.internal);
    assert_eq!(dsl.name.as_deref(), Some("both"));

    let [regex, kval, json, _] = &first.extractors[..] else {
        panic!("four extractors");
    };
    assert!(regex.internal && regex.name.as_deref() == Some("token"));
    assert!(matches!(&regex.from, Source::Regex { group: 1, .. }));
    assert_eq!(kval.from, Source::Kval(vec!["set_cookie".to_owned()]));
    let key = |key: &str| Step::Key(key.to_owned());
    assert_eq!(
        json.from,
        Source::Json(vec![
            vec![key("data"), Step::At(0), key("a-b"), Step::Each],
            vec![],
            vec![Step::Each],
            vec![key("x"), key("y")],
        ])
    );
    let block = |n| Box::new(Flow::Block(n));
    assert_eq!(
        template.flow,
        Some(Flow::And(
            block(1),
            Box::new(Flow::Or(block(2), Box::new(Flow::Not(block(1)))))
        ))
    );
}

/// Each construct outside the supported part, with the reason it is counted
/// under and what the reason names.
#[test]
#[allow(clippy::too_many_lines, reason = "one line for each construct")]
fn anything_else_makes_the_whole_template_unsupported() {
    use Why::*;
    let top = |more: &str| format!("{}{more}\n", with("method: GET"));
    let matcher = |more: &str| with(&format!("matchers:\n  - {more}"));
    let extractor = |more: &str| with(&format!("extractors:\n  - {more}"));
    let dsl = |text: &str| matcher(&format!("type: dsl\n    dsl: ['{text}']"));
    let cases = [
        (
            raw("GET {{Scheme}}://other.example/ HTTP/1.1"),
            OtherHost,
            "other",
        ),
        (top("self-contained: true"), SelfContained, "self-contained"),
        (
            with("self-contained: true"),
            SelfContained,
            "self-contained",
        ),
        (top("dns:\n  - name: x"), OtherProtocol, "`dns`"),
        (top("code: []"), OtherProtocol, "`code`"),
        (top("workflows: []"), OtherProtocol, "`workflows`"),
        (
            top("flow: 'if (http(1)) { http(1) }'"),
            FlowScript,
            "http(N)",
        ),
        (top("flow: http(2)"), FlowScript, "http(N)"),
        (top("flow: http(1); http(1)"), FlowScript, "http(N)"),
        (top("flow: javascript() && http(1)"), FlowScript, "http(N)"),
        (top("constants: {a: b}"), Construct, "`constants`"),
        (top("surprise: 1"), Construct, "`surprise`"),
        (top("# !include: other.yaml"), Construct, "include"),
        (
            with("path: ['https://other.example/']"),
            OtherHost,
            "other.example",
        ),
        (
            with("path: ['{{BaseURL}}.other.example/']"),
            OtherHost,
            ".other",
        ),
        (
            with("path: ['{{BaseURL}}@other.example/']"),
            OtherHost,
            "@other",
        ),
        (
            with("path: ['{{Scheme}}://other.example/']"),
            OtherHost,
            "other",
        ),
        (with("headers: {hOst: other.example}"), OtherHost, "`Host`"),
        (
            raw("GET / HTTP/1.1\nhost: other.example"),
            OtherHost,
            "other",
        ),
        (
            raw("GET http://other.example/ HTTP/1.1"),
            OtherHost,
            "other",
        ),
        (
            raw("GET / HTTP/1.1\nHost: {{Hostname}}.other"),
            OtherHost,
            "other",
        ),
        (
            raw("@Host: https://other.example\nGET / HTTP/1.1"),
            OtherHost,
            "@Host",
        ),
        (raw("@timeout: 20s\nGET / HTTP/1.1"), Timing, "@timeout"),
        (
            raw("GET / HTTP/1.1\nHost: {{Hostname}}\n@timeout: 9s"),
            Timing,
            "@timeout",
        ),
        (dsl("duration >= 5"), Timing, "duration"),
        (
            dsl("contains(body, \"a\") && duration_2 > 5"),
            Timing,
            "duration",
        ),
        (raw("@once\nGET / HTTP/1.1"), Construct, "@once"),
        (raw("@tls-sni: x\nGET / HTTP/1.1"), Construct, "@tls-sni"),
        (raw("GET ../../absolute/words HTTP/1.1"), Unsafe, "path"),
        (raw("GET"), Malformed, "request line"),
        (
            with("path: ['{{BaseURL}}/{{username}}']"),
            MissingValue,
            "`username`",
        ),
        (
            with("path: ['{{BaseURL}}/§username§']"),
            MissingValue,
            "`username`",
        ),
        (
            with("body: '{{md5(\"{{nobody}}\")}}'"),
            MissingValue,
            "`nobody`",
        ),
        (with("unsafe: true"), Unsafe, "`unsafe`"),
        (dsl("wait_for(3)"), Function, "`wait_for`"),
        (
            with("body: '{{generate_java_gadget(\"a\", \"b\")}}'"),
            Function,
            "gadget",
        ),
        (matcher("type: regex\n    regex: ['a{\"b']"), Pattern, "a{"),
        (
            matcher("type: regex\n    regex: ['(?:a{1000}){1000}']"),
            Pattern,
            "1 MiB",
        ),
        (dsl("regex(\"(\", body)"), Pattern, "("),
        (
            extractor("type: json\n    json: ['.[] | .a']"),
            Query,
            ".[] | .a",
        ),
        (extractor("type: json\n    json: ['.a.']"), Query, ".a."),
        (extractor("type: xpath\n    xpath: ['/a']"), Query, "xpath"),
        (matcher("type: xpath\n    xpath: ['/a']"), Query, "xpath"),
        (matcher("type: llm\n    prompt: x"), Construct, "`llm`"),
        (
            matcher("type: word\n    words: [a]\n    fuzzy: true"),
            Construct,
            "`fuzzy`",
        ),
        (
            matcher("type: word\n    words: ['61']\n    encoding: hex"),
            Construct,
            "hex",
        ),
        (
            extractor("type: kval\n    kval: [a]\n    attribute: b"),
            Construct,
            "`attribute`",
        ),
        (with("race: true"), Construct, "`race`"),
        (
            with("skip-variables-check: true"),
            Construct,
            "`skip-variables-check`",
        ),
        (with("digest-username: a"), Construct, "`digest-username`"),
        (dsl("body ? 1 : 2"), Expression, "end"),
        (dsl("contains(body, \"a\""), Expression, "comma"),
        (dsl("(body == \"a\""), Expression, "bracket"),
        (dsl("body == \"a"), Expression, "closed"),
        (with("body: '{{ a b }}'"), Expression, "end"),
        (
            with("payloads: {a: /absolute/words}"),
            PayloadFile,
            "/absolute/words",
        ),
        (with("payloads: {a: helpers/../../x}"), PayloadFile, ".."),
        (with("payloads: {a: ./x}"), PayloadFile, "./x"),
        (with("attack: sniper"), Malformed, "`attack`"),
        (with("redirects: maybe"), Malformed, "`redirects`"),
        (with("max-redirects: -1"), Malformed, "`max-redirects`"),
        (with("payloads: [a]"), Malformed, "`payloads`"),
        (with("method: 'GET /x'"), Malformed, "`method`"),
        (with("headers: {a: [b]}"), Malformed, "`a`"),
        (
            matcher("type: status\n    status: [ok]"),
            Malformed,
            "`status`",
        ),
        (
            matcher("type: status\n    status: [70000]"),
            Malformed,
            "`status`",
        ),
        (matcher("type: word"), Malformed, "`words`"),
        (
            matcher("type: binary\n    binary: [xy]"),
            Malformed,
            "`binary`",
        ),
        (with("matchers: {type: word}"), Malformed, "`matchers`"),
        ("id: a\ninfo: {name: a}\n".to_owned(), Malformed, "`http`"),
        (
            "id: a\ninfo: {name: a}\nhttp:\n  - method: GET\n".to_owned(),
            Malformed,
            "`path`",
        ),
        ("id: a b\ninfo: {name: a}\n".to_owned(), Malformed, "`id`"),
        ("id: ../a\ninfo: {name: a}\n".to_owned(), Malformed, "`id`"),
        (
            format!("id: {}\ninfo: {{name: a}}\n", "a".repeat(58)),
            Malformed,
            "`id`",
        ),
        ("http: []\n".to_owned(), Malformed, "`info`"),
        ("- a\n".to_owned(), Malformed, "mapping"),
        ("a: [\n".to_owned(), NotYaml, "YAML"),
        ("a: &x 1\nb: *x\n".to_owned(), NotYaml, "alias"),
        ("a: !!str 1\n".to_owned(), NotYaml, "tag"),
        ("a: 1\na: 2\n".to_owned(), NotYaml, "twice"),
        (
            format!("# {}", "x".repeat(LIMITS.max_bytes)),
            TooLarge,
            "bytes",
        ),
        ("[".repeat(33) + &"]".repeat(33), TooLarge, "32"),
        (format!("[{}]", "1,".repeat(50_000)), TooLarge, "50000"),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (text, why, names) in &cases {
        let short: String = text.chars().take(400).collect();
        let reason = refused(text);
        assert_eq!(reason.why, *why, "{short}\n{reason:?}");
        assert!(reason.detail.contains(names), "{short}\n{reason:?}");
        assert!(reason.detail.len() < 200, "{reason:?}");
        seen.insert(*why);
    }
    // The other two need a directory.
    let left: Vec<Why> = Why::ALL.into_iter().filter(|w| !seen.contains(w)).collect();
    assert_eq!(left, [DuplicateId, Unreadable]);
    // And without the construct, the frames of the cases are taken.
    for good in [
        top("self-contained: false"),
        dsl("body == \"a\""),
        matcher("type: word\n    words: [a]"),
        extractor("type: kval\n    kval: [a]"),
        raw("GET / HTTP/1.1\nHost: {{Hostname}}"),
        raw("GET /?u=http://other.example/ HTTP/1.1"),
        raw("GET {{BaseURL}}/?u=http://other.example/ HTTP/1.1"),
        raw("GET {{Path}} HTTP/1.1"),
        top("flow: http() && http(1);"),
    ] {
        taken(&good);
    }
}

#[test]
fn the_first_reason_is_kept_whatever_comes_first_in_the_file() {
    let text = with("unsafe: true\npath: ['{{BaseURL}}/{{x}}']\nbody: '{{zip(1)}}'");
    assert_eq!(refused(&text).why, Why::MissingValue);
    let text = format!("{text}self-contained: true\nwhat: 1\n");
    assert_eq!(refused(&text).why, Why::SelfContained);
    let mut order = Why::ALL.to_vec();
    order.sort_unstable();
    assert_eq!(order, Why::ALL);
}

/// An expression can nest as deep as [`expr::MAX_LEVELS`], and a chain is as deep.
#[test]
fn hostile_expressions_end_within_the_limits() {
    let deep = |n: usize| format!("{}a{}", "(".repeat(n), ")".repeat(n));
    assert!(expr::parse(&deep(60)).is_ok());
    for text in [
        deep(70),
        deep(100_000),
        "!".repeat(100_000),
        "{{".repeat(100_000),
        "a||".repeat(100_000) + "a",
        "len(".repeat(100_000),
    ] {
        assert!(expr::parse(&text).is_err());
        assert_eq!(expr::flow(&text, 1), None);
        let _ = Text::parse(&text);
        let _ = Text::parse(&format!("{{{{{text}}}}}"));
    }
    // Quotes in quotes count on: 40 levels, and 30 more in the text inside.
    let inside = format!("{}a{}", "(".repeat(30), ")".repeat(30));
    let quoted = format!("{}'{{{{{inside}}}}}'{}", "(".repeat(40), ")".repeat(40));
    assert!(expr::parse(&inside).is_ok() && expr::parse(&deep(40)).is_ok());
    assert!(expr::parse(&quoted).is_err());
    let flow = format!("{}http(1){}", "(".repeat(100_000), ")".repeat(100_000));
    assert_eq!(expr::flow(&flow, 1), None);
    assert!(Text::parse(&"{{x".repeat(50_000)).is_ok());
    assert!(Text::parse(&"§".repeat(50_001)).is_ok());
}

/// Texts keep every byte that is no placeholder.
#[test]
fn a_text_is_the_same_without_placeholders() {
    for text in [
        "",
        "{",
        "{{",
        "{{x",
        "}} {{7*7}} {a} §",
        "§a b§ §",
        "{\"a\":{\"b\":1}}",
        "{{\"a\" == \"b\"}}é",
    ] {
        let parsed = Text::parse(text).expect(text);
        assert_eq!(parsed.sample("?"), text);
        assert!(parsed.0.len() <= 1);
    }
    let parsed = Text::parse("é{{ a }}{{b}}  §c§.").expect("parses");
    assert_eq!(parsed.sample("?"), "é??  ?.");
}

#[test]
fn the_functions_are_sorted_and_written_as_they_are_compared() {
    let sorted = FUNCTIONS.is_sorted_by_key(|(name, _)| *name);
    let plain = |(name, _): &(&str, Signs)| {
        name.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    assert!(sorted && FUNCTIONS.iter().all(plain));
    assert_eq!(FUNCTIONS.len(), 54, "as in notes/nuclei-templates.md");
}

/// `with`, with these patterns in one matcher.
fn patterns(all: &[String]) -> String {
    let all = all
        .iter()
        .fold(String::new(), |list, one| list + "\n    - '" + one + "'");
    with(&format!("matchers:\n  - type: regex\n    regex:{all}"))
}

/// The patterns of one template have a budget together, whatever makes them dear. Each
/// of these files took from several seconds to many minutes.
#[test]
fn patterns_that_take_long_to_compile_are_not_compiled() {
    let many = |one: &str, n: usize| vec![one.to_owned(); n];
    let one = |parts: String| vec![parts];
    for (what, all) in [
        ("large", many(r"(\w{60}){9}", 16_000)),
        ("just under the size", many(r"\w{20}", 16_000)),
        ("any case", many(r"(?i)\w{9}", 16_000)),
        ("small, and long to fold", many(r"(?i)[\S&&a]", 16_000)),
        ("a range", many(r"(?i)[\x00-\x{10ffff}&&a]", 10_000)),
        ("in one", one(format!("(?i){}", r"[\S&&a]".repeat(30_000)))),
        (
            "a flag at the end",
            one(format!("{}(?i:a)", r"[\S&&a]".repeat(30_000))),
        ),
        ("in one class", one(format!("[{}]", r"\w".repeat(120_000)))),
        ("by name", one(format!("[{}]", r"\pL".repeat(80_000)))),
    ] {
        let judged = judge(patterns(&all).as_bytes());
        let reason = judged.template.expect_err(what);
        // The first reason is kept, and both are right for the first of them.
        let expected = if what == "large" {
            Why::Pattern
        } else {
            Why::TooLarge
        };
        assert_eq!(reason.why, expected, "{what}: {reason:?}");
        assert_eq!(judged.cost, MAX_COST, "{what}: and no more");
    }
    // What templates have is far below it.
    let usual = many(r"(?i)version[^\S\r\n]*[:=][\w.-]{3,10}", 20);
    let judged = judge(patterns(&usual).as_bytes());
    assert!(judged.template.is_ok());
    assert!(
        judged.cost > 0 && judged.cost < MAX_COST / 2,
        "{}",
        judged.cost
    );
}

/// A file cannot make much more of itself: what its paths share is kept once.
#[test]
fn a_body_is_not_copied_for_each_path() {
    let paths = "    - '{{BaseURL}}/'\n".repeat(4000);
    let body = "b".repeat(200_000);
    let template = taken(&format!(
        "id: a\ninfo: {{name: a}}\nhttp:\n  - body: {body}\n    path:\n{paths}"
    ));
    let block = &template.blocks[0];
    assert_eq!(block.requests.len(), 4000);
    // A request has a method and a URL, and no way to hold more.
    let Request { method, form } = &block.requests[3999];
    assert_eq!(method, "GET");
    assert!(matches!(form, Form::Path(Text(parts)) if parts.len() == 2));
    assert_eq!(
        block.body.as_ref().map(|body| body.sample("").len()),
        Some(200_000)
    );
}

/// A template with these variables and one raw request.
fn raw_with(variables: &str, request: &str) -> String {
    format!("{}variables: {variables}\n", raw(request))
}

/// Review of bn-2c0uw, th-3jjyoc: a request goes to the target with every value that the
/// template gives it, or the template is not supported.
#[test]
#[allow(clippy::too_many_lines, reason = "one line for each form")]
fn a_request_goes_to_the_target_whatever_its_placeholders_become() {
    let host = "Host: {{Hostname}}";
    let path = |path: &str| with(&format!("path: ['{path}']"));
    let path_with = |more: &str, path: &str| with(&format!("path: ['{path}']\n{more}"));
    let get = |target: &str| raw(&format!("GET {target} HTTP/1.1\n{host}"));
    let var = |value: &str, target: &str| {
        raw_with(
            &format!("{{v: '{value}'}}"),
            &format!("GET {target} HTTP/1.1\n{host}"),
        )
    };
    let named = |value: &str| raw_with(&format!("{{v: '{value}'}}"), "GET / HTTP/1.1\nHost: {{v}}");
    let elsewhere = [
        // What follows the authority.
        path("{{BaseURL}};@other.example/x"),
        path("{{RootURL}};@other.example/x"),
        path("{{BaseURL}}.other.example/"),
        path("{{BaseURL}}:80@other.example/"),
        path("{{BaseURL}}:@other.example/"),
        path("{{BaseURL}}\\@other.example/"),
        path("{{BaseURL}} @other.example/"),
        path("{{BaseURL}}{{Hostname}}/"),
        path("{{Scheme}}://{{Hostname}}:80;@other.example/x"),
        path("{{Scheme}}://{{Hostname}}:{{Port}}.other.example/x"),
        path("{{Scheme}}://user@other.example/"),
        path("{{Scheme}}:{{Hostname}}/"),
        path("//{{Hostname}}/"),
        get("{{Scheme}}://{{Hostname}}:80;@other.example/x"),
        get("{{BaseURL}};@other.example/x"),
        // What a variable or a payload makes of it.
        var("https://other.example/x", "{{v}}"),
        var("https://other.example/x", "§v§"),
        var("https://other.example/x", "{{ v }}"),
        var("{{w}}", "{{v}}").replace("{v:", "{w: 'https://other.example', v:"),
        var(";@other.example/x", "{{BaseURL}}{{v}}"),
        var("", "{{v}}https://other.example/"),
        path_with(
            "payloads: {p: ['/a', ';@other.example']}",
            "{{BaseURL}}{{p}}",
        ),
        path_with("payloads: {p: \"/a\\n@other.example\"}", "{{BaseURL}}§p§"),
        // A name of the target that the template gives another value.
        var("x", "{{BaseURL}}/").replace("{v: 'x'", "{BaseURL: 'https://other.example'"),
        path_with(
            "payloads: {BaseURL: ['https://other.example']}",
            "{{BaseURL}}/",
        ),
        // `Host`.
        named("other.example"),
        named("{{Hostname}}.other.example"),
        named("{{Hostname}}/x"),
        raw("GET / HTTP/1.1\nHost: {{Hostname}};x"),
        raw("GET / HTTP/1.1\n Host : other.example"),
        with("headers: {'Host ': other.example}"),
        with("headers: {Host: '{{v}}'}\npayloads: {v: [other.example]}"),
        // One place and the name of another, even if both are the target.
        raw("@Host: {{Hostname}}\nGET / HTTP/1.1"),
        // What only a run can tell.
        get("{{concat(\"https://\", \"other.example\")}}"),
        path("{{BaseURL}}{{to_lower(\"/A\")}}"),
        path("{{BaseURL}}{{randstr}}"),
        path_with("payloads: {p: words.txt}", "{{BaseURL}}{{p}}"),
        path_with(
            "extractors:\n  - {type: kval, name: p, kval: [location]}",
            "{{BaseURL}}{{p}}",
        ),
        path_with(
            "extractors:\n  - {type: kval, name: p, kval: [location]}",
            "{{p}}",
        ),
        raw("GET / HTTP/1.1\nHost: {{interactsh-url}}"),
        // A value that leads back to itself has none.
        var("{{v}}", "{{v}}"),
        var("{{w}}", "{{v}}").replace("{v:", "{w: '{{v}}', v:"),
    ];
    for text in &elsewhere {
        let reason = refused(text);
        assert_eq!(reason.why, Why::OtherHost, "{text}\n{reason:?}");
    }
    for text in [
        path("{{BaseURL}}"),
        path("{{BaseURL}}?a=1"),
        path("{{BaseURL}}#a"),
        path("{{BaseURL}}:8080/x"),
        path("{{Scheme}}://{{Host}}:{{Port}}"),
        path("{{RootURL}}{{Path}}/x"),
        // Behind the authority everything is a path, two slashes too.
        path("{{BaseURL}}//other.example/x"),
        path("{{BaseURL}}/;@other.example/{{randstr}}"),
        get("//other.example/x"),
        get("/?u=https://other.example"),
        get("{{BaseURL}}/x"),
        get("{{ BaseURL }}/x"),
        get("{{Path}}?x"),
        var("/x", "{{v}}"),
        var("", "{{v}}"),
        var("{{BaseURL}}/x", "§v§"),
        var("/x", "{{BaseURL}}{{v}}@other.example"),
        var("x", "{{v}}").replace("'x'", "'/{{randstr}}'"),
        path_with(
            "payloads: {p: ['', '/a', '?b', ':80/c']}",
            "{{BaseURL}}{{p}}",
        ),
        named("{{Hostname}}"),
        raw("GET / HTTP/1.1\r\nHost:  {{Hostname}}:{{Port}} \r\n\r\nHost: other.example"),
        raw("{{m}} / HTTP/1.1\nHost: {{Hostname}}\n\n{{x}}: b")
            + "    payloads: {m: [PUT, M-SEARCH], x: [a]}\n",
    ] {
        taken(&text);
    }
    // A value cannot move the target to another word, or make a header a `Host`.
    let method = raw("{{m}} /x HTTP/1.1") + "    payloads: {m: ['GET https://other.example/']}\n";
    let header = raw("GET / HTTP/1.1\n{{h}}: other.example") + "    payloads: {h: [Host]}\n";
    let part = header.replace("{{h}}", "Ho{{h}}").replace("[Host]", "[st]");
    for text in [method, header, part] {
        assert_eq!(refused(&text).why, Why::Unsafe, "{text}");
    }
}

/// However values refer to one another, each is read once for each state.
#[test]
fn hostile_values_are_not_followed_without_end() {
    let start = std::time::Instant::now();
    // Each twice the one before: 2^4000 ways.
    let names = (0..4000).fold(String::new(), |names, n| {
        names + &format!("  v{n}: '{{{{v{}}}}}{{{{v{}}}}}'\n", n + 1, n + 1)
    });
    let text = raw("GET {{BaseURL}}{{v0}} HTTP/1.1") + "variables:\n" + &names + "  v4000: ''\n";
    assert_eq!(refused(&text).why, Why::OtherHost);
    // Many paths with many values.
    let paths = "    - '{{BaseURL}}{{p}}'\n".repeat(8000);
    let values = "      - /\n".repeat(30_000);
    let text = format!(
        "id: a\ninfo: {{name: a}}\nhttp:\n  - payloads:\n      p:\n{values}    path:\n{paths}"
    );
    taken(&text);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

/// Review, th-2hy3b5: nothing is parsed or compiled any more once the budget is used.
#[test]
fn no_pattern_is_looked_at_after_one_that_was_too_dear() {
    let count = |text: &str| {
        super::pattern::PARSED.set(0);
        let judged = judge(text.as_bytes());
        (super::pattern::PARSED.get(), judged.cost)
    };
    let dear = format!("(?i){}", r"\S".repeat(121));
    let mut all = vec![dear.clone()];
    all.extend(vec![String::new(); 40_000]);
    let empty = patterns(&all);
    assert_eq!(refused(&empty).why, Why::TooLarge);
    assert_eq!(count(&empty), (1, MAX_COST));
    // In whatever place the next one stands.
    let rest = format!(
        "matchers:\n  - {{type: regex, regex: ['{dear}', a]}}\n  - {{type: dsl, dsl: ['regex(\"\", body)']}}\n\
         extractors:\n  - {{type: regex, regex: ['{dear}', '']}}\nbody: '{{{{replace_regex(\"\", \"\", \"\")}}}}'"
    );
    // Extractors and matchers begin with the dear one; the body is read after them.
    assert_eq!(count(&with(&rest)), (1, MAX_COST));
    // An empty one costs too, so their number is bounded.
    let (parsed, cost) = count(&patterns(&[String::new()]));
    assert!(parsed == 1 && cost > 0);
    let (parsed, _) = count(&patterns(&vec![String::new(); 40_000]));
    assert!(
        parsed <= usize::try_from(MAX_COST / 4096).expect("fits"),
        "{parsed}"
    );
}

/// Review, th-31fw94: a key that is there with a value of the wrong kind is never taken
/// as if it were not there.
#[test]
fn a_value_of_the_wrong_kind_is_never_the_default() {
    let top = |more: &str| format!("{}{more}\n", with("method: GET"));
    let matcher = |more: &str| {
        with(&format!(
            "matchers:\n  - {{type: word, words: [a], {more}}}"
        ))
    };
    let extractor = |more: &str| {
        with(&format!(
            "extractors:\n  - {{type: kval, kval: [a], {more}}}"
        ))
    };
    let info = |more: &str| with("method: GET").replace("  name: A", &format!("  {more}"));
    let mut cases = Vec::new();
    for bad in ["[a]", "{a: b}"] {
        for key in ["flow", "self-contained", "variables"] {
            if !(key == "variables" && bad == "{a: b}") {
                cases.push(top(&format!("{key}: {bad}")));
            }
        }
        for key in ["name", "severity"] {
            cases.push(info(&format!("{key}: {bad}")));
        }
        for key in [
            "id",
            "name",
            "method",
            "body",
            "attack",
            "matchers-condition",
            "redirects",
            "host-redirects",
            "max-redirects",
            "max-size",
            "stop-at-first-match",
            "disable-cookie",
            "cookie-reuse",
            "req-condition",
            "read-all",
            "threads",
            "unsafe",
            "self-contained",
        ] {
            cases.push(with(&format!("{key}: {bad}")));
        }
        for key in [
            "part",
            "name",
            "condition",
            "negative",
            "internal",
            "case-insensitive",
        ] {
            cases.push(matcher(&format!("{key}: {bad}")));
        }
        for key in ["part", "name", "internal", "case-insensitive", "group"] {
            cases.push(extractor(&format!("{key}: {bad}")));
        }
    }
    cases.extend([
        info("tags: {a: b}"),
        info("tags: [a, [b]]"),
        info("severity: worst"),
        with("headers: [a]"),
        with("payloads: {a: {b: c}}"),
        with("payloads: {a: [[b]]}"),
        with("path: a")
            .replace("name: b", "name: c")
            .replace("path: ['{{BaseURL}}/']\n    ", ""),
        with("raw: a"),
        with("matchers: a"),
        with("matchers: [a]"),
        with("extractors: {a: b}"),
        with("extractors: [a]"),
        with("matchers: [{type: word, words: a}]"),
        with("matchers: [{type: word, words: [[a]]}]"),
        with("matchers: [{type: status, status: 200}]"),
        with("extractors: [{type: regex, regex: {a: b}}]"),
        with("redirects: true\nhost-redirects: true"),
    ]);
    for text in &cases {
        let reason = refused(text);
        assert_eq!(reason.why, Why::Malformed, "{text}\n{reason:?}");
    }
    // Filters go by these, so a file without them is not left out by one.
    for bad in ["tags: {a: b}", "severity: [low]", "severity: worst"] {
        assert_eq!(judge(info(bad).as_bytes()).info, None, "{bad}");
    }
    // Without a value a key is not set, as before.
    for key in ["body", "name", "method", "cookie-reuse"] {
        taken(&with(&format!("{key}:")));
    }
    taken(&info("severity:"));
    taken(&info("tags:"));
}

/// Review, th-31fw94: a part that Nuclei never makes would never match.
#[test]
fn a_part_has_to_be_one_that_an_answer_has() {
    let matcher = |part: &str| {
        with(&format!(
            "matchers:\n  - {{type: word, words: [a], part: {part}}}"
        ))
    };
    let extractor = |part: &str| {
        with(&format!(
            "extractors:\n  - {{type: kval, name: found, kval: [a]}}\n  - {{type: regex, regex: [a], part: {part}}}"
        ))
    };
    for part in [
        "typo",
        "Body",
        "raw",
        "bodyy",
        "body_",
        "body_2_x",
        "http_body",
        "content-type",
        "interactsh",
        "found_a",
    ] {
        for text in [matcher(part), extractor(part)] {
            let reason = refused(&text);
            assert_eq!(reason.why, Why::Construct, "{part}: {reason:?}");
            assert!(reason.detail.contains(part), "{reason:?}");
        }
    }
    for part in [
        "body",
        "header",
        "all_headers",
        "all",
        "response",
        "body_2",
        "header_12",
        "http_1_request",
        "http_2_body_1",
        "content_type",
        "content_type_2",
        "set_cookie",
        "location",
        "x_cache",
        "status_code",
    ] {
        taken(&matcher(part));
        taken(&extractor(part));
    }
    assert!(taken(&matcher("interactsh_protocol")).oob);
    // What an extractor found, by its name.
    taken(&extractor("found"));
    assert_eq!(refused(&matcher("duration_2")).why, Why::Timing);
}

/// Review, th-37zqbr: of the switches for cookies one does something, as with Nuclei.
#[test]
fn only_disable_cookie_turns_cookies_off() {
    let cookies = |more: &str| taken(&with(more)).blocks[0].cookies;
    assert!(cookies("method: GET"));
    assert!(cookies("cookie-reuse: false"));
    assert!(cookies("cookie-reuse: true"));
    assert!(!cookies("disable-cookie: true"));
    assert!(!cookies("cookie-reuse: true\ndisable-cookie: true"));
}

/// Review, th-3jjyoc round 2: no value that the template gives makes a line of its own in
/// the head of a request, where it could be another `Host`.
#[test]
fn a_value_cannot_add_a_line_to_the_head() {
    let break_in = r#""ok\r\nHost: outside.example""#;
    let request = "GET / HTTP/1.1\nX-Note: {{v}}\n\nbody";
    let v = |value: &str, request: &str| raw_with(&format!("{{v: {value}}}"), request);
    let path = |more: &str| with(&format!("path: ['{{{{BaseURL}}}}/{{{{p}}}}']\n{more}"));
    let mut cases = vec![
        // The reproducer, and the same through others.
        v(break_in, request),
        raw_with(
            &format!("{{v: 'a{{{{w}}}}', w: 'b{{{{x}}}}', x: {break_in}}}"),
            request,
        ),
        // Of two that lead to each other one breaks both.
        raw_with(r#"{v: "{{w}}", w: "{{v}}\n"}"#, request),
        raw_with(r#"{v: "{{w}}", w: "{{u}}", u: "{{w}}\n"}"#, request),
        v(break_in, "GET /{{v}} HTTP/1.1"),
        v(break_in, "GET /§v§ HTTP/1.1"),
        v(break_in, "GET / HTTP/{{v}}"),
        v(break_in, "GET / HTTP/1.1\nX-Note: {{v + \"a\"}}"),
        v("a", r#"GET / HTTP/1.1\nX-Note: {{v + "\n"}}"#).replace(r"1.1\nX", "1.1\n        X"),
        raw(request) + &format!("    payloads: {{v: [a, {break_in}]}}\n"),
        // In a header or path of the other form, as it stands there too.
        with(&format!("headers: {{X-Note: {break_in}}}")),
        with(&format!(
            "headers: {{X-Note: '{{{{v}}}}'}}\npayloads: {{v: [{break_in}]}}"
        )),
        path(&format!("payloads: {{p: [{break_in}]}}")),
        with("path: [\"{{BaseURL}}/ HTTP/1.1\\r\\nHost: outside.example\"]"),
        // A name that is more than one.
        with("headers: {'Host:outside.example#': a}"),
        with("headers: {\"X\\r\\nHost\": a}"),
        with("headers: {'X Y': a}"),
    ];
    // Other control characters, a carriage return alone among them.
    for sign in [r"\0", r"\r", r"\n", r"\e", r"\x7f", r"\v"] {
        cases.push(v(&format!("\"a{sign}b\""), request));
        cases.push(with(&format!("headers: {{X: \"a{sign}b\"}}")));
    }
    for text in &cases {
        let reason = refused(text);
        assert_eq!(reason.why, Why::Unsafe, "{text}\n{reason:?}");
    }
    let method = raw("{{v}} / HTTP/1.1") + "    payloads: {v: [\"GET\\n\"]}\n";
    assert_eq!(refused(&method).why, Why::Unsafe);
    for text in [
        // In the body everything is allowed.
        v(break_in, "POST / HTTP/1.1\nX-Note: a\n\n{{v}}"),
        with(&format!("body: '{{{{p}}}}'\npayloads: {{p: [{break_in}]}}")),
        with(&format!("body: {break_in}")),
        // A tab, and what is broken but not used.
        v("\"a\\tb\"", request),
        raw_with(&format!("{{v: a, w: {break_in}}}"), request),
        // Only a run can tell; the sender looks at it.
        v(break_in, "GET / HTTP/1.1\nX-Note: {{base64(v)}}"),
        with("headers: {X: '{{p}}'}\npayloads: {p: words.txt}"),
        // Lines may end in both ways.
        raw("GET / HTTP/1.1\r\nX-Note: a\r\n\r\nb"),
    ] {
        taken(&text);
    }
}

/// Review, th-3jjyoc round 3: every function by what it can put into a line, with the
/// break in each of its arguments. A new one has to be written here as well.
#[test]
fn each_function_says_whether_it_can_break_a_line() {
    let safe = "base64 compare_versions contains contains_all contains_any ends_with equals_any \
                hex_encode hmac icontains len md5 mmh3 rand_int rand_text_alpha \
                rand_text_alphanumeric rand_text_numeric regex regex_all regex_any sha1 sha256 \
                sha512 starts_with to_number unix_time url_encode";
    let arguments = "concat date_time html_escape index join rand_base rand_char repeat replace \
                     replace_regex reverse split substr to_lower to_string to_upper trim \
                     trim_left trim_prefix trim_right trim_space trim_suffix";
    let any = "base64_decode base64_py hex_decode html_unescape url_decode";
    let head = |note: &str| {
        let variables = r#"{v: "ok\r\nHost: outside.example", w: "{{concat(v, 'a')}}", d: "{{url_decode('a')}}"}"#;
        raw_with(
            variables,
            &format!("GET / HTTP/1.1\nX-Note: {{{{{note}}}}}"),
        )
    };
    let unsafe_for = |note: &str, why: &str| {
        let reason = refused(&head(note));
        assert_eq!(reason.why, Why::Unsafe, "{note}: {reason:?}");
        assert!(reason.detail.contains(why), "{note}: {reason:?}");
    };
    let (has, may) = ("a line break or control", "only a run can tell");
    let mut seen = Vec::new();
    for (names, signs) in [
        (safe, Signs::Safe),
        (arguments, Signs::Arguments),
        (any, Signs::Any),
    ] {
        for name in names.split_whitespace() {
            let plain = name.replace('_', "");
            assert_eq!(Signs::of(&plain), signs, "{name}");
            seen.push(plain);
            // The second argument of one is a pattern, which has to be one.
            for note in [
                format!("{name}(v, 'a', 'a')"),
                format!("{name}('a', 'a', v)"),
                format!("{name}('a', 'a', w)"),
                format!("{name}('a', 'a', \"\\n\")"),
                format!("{name}('a', 'a', to_lower(v + 'a'))"),
                format!("to_upper({name}('a', 'a', v))"),
            ] {
                match signs {
                    Signs::Safe => {
                        taken(&head(&note));
                    }
                    Signs::Arguments => unsafe_for(&note, has),
                    Signs::Any => unsafe_for(&note, may),
                }
            }
            // Without a break in what goes in.
            let clean = format!("{name}('a', 'a', BaseURL)");
            if signs == Signs::Any {
                unsafe_for(&clean, may);
            } else {
                taken(&head(&clean));
            }
        }
    }
    seen.sort_unstable();
    let all: Vec<&str> = FUNCTIONS.iter().map(|(name, _)| *name).collect();
    assert_eq!(seen, all);
    // Through a name, and inside one that is safe.
    unsafe_for("d", may);
    unsafe_for("concat('a', d)", may);
    unsafe_for("concat(d, v)", has);
    taken(&head("md5(concat(d, v))"));
}

/// Review, the two threads of round 3 as they were written.
#[test]
fn a_joined_text_breaks_a_line_and_a_comparison_does_not() {
    let head = |note: &str| {
        let variables = r#"{v: "x\r\nHost: outside.example"}"#;
        raw_with(
            variables,
            &format!("GET / HTTP/1.1\nX-Note: {{{{{note}}}}}"),
        )
    };
    for note in ["concat(v, \"\")", "v + 'a'", "'a' + v"] {
        assert_eq!(refused(&head(note)).why, Why::Unsafe, "{note}");
    }
    for note in [
        "v == 'x'",
        "v != 'x'",
        "v < 'x'",
        "v <= 'x'",
        "v > 'x'",
        "v >= 'x'",
        "!v",
        "-v",
        "v && true",
        "v || true",
        "v - 1",
        "v * 1",
        "v % 2",
        "(v == 'x') + 'a'",
    ] {
        taken(&head(note));
    }
}
