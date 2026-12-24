use super::*;

fn destination(port: u16) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: "app.example.test".to_owned(),
        port,
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_790_000_000).expect("a time")
}

fn target_of(message: &Message) -> String {
    let Message::Request { request, .. } = message else {
        panic!("not a request");
    };
    request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    })
}

fn list(words: &[&str]) -> Vec<Payload> {
    words.iter().map(|w| w.as_bytes().to_vec()).collect()
}

fn built(dir: &str, words: &[&str], known: &[&str], baseline: u64) -> Result<Built, BuildError> {
    let known: BTreeSet<String> = known.iter().map(|k| (*k).to_owned()).collect();
    build(Inputs {
        flow: None,
        destination: destination(80),
        dir,
        list: list(words),
        known: &known,
        seed: 7,
        baseline,
        now: now(),
    })
}

#[test]
fn the_made_up_names_repeat_with_the_seed_and_differ_in_shape() {
    assert_eq!(names(7, 5), names(7, 5));
    assert_ne!(names(7, 2), names(8, 2));
    let five = names(1, 5);
    assert_eq!(five.len(), 5);
    assert!(five[0].starts_with("tp") && !five[0].contains(['/', '.']));
    assert_eq!(five[1].matches('/').count(), 1);
    assert_eq!(five[2].matches('.').count(), 1);
    assert!(!five[3].contains(['/', '.']), "the shapes repeat");
    assert_eq!(five[4].matches('/').count(), 1, "the shapes repeat");
    let mut sorted = five;
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 5, "no name twice");
    assert_eq!(names(1, 0).len(), 0);
}

#[test]
fn found_is_a_different_answer_with_a_status_that_says_a_path_is_there() {
    for status in [200, 204, 301, 302, 304, 401, 403, 405] {
        assert!(is_found(Some("different"), Some(status)), "{status}");
    }
    for status in [100, 404, 410, 429, 500, 502, 503] {
        assert!(!is_found(Some("different"), Some(status)), "{status}");
    }
    // The same answer as a missing name, a challenge, no verdict and no
    // answer are never found, whatever the status.
    for diff in [Some("same"), Some("blocked"), None] {
        assert!(!is_found(diff, Some(200)), "{diff:?}");
    }
    assert!(!is_found(Some("different"), None));
}

#[test]
fn a_directory_is_read_from_a_url_and_from_a_recorded_target() {
    let url = |text: &str| directory_of_url(&Url::parse(text).expect("url"));
    assert_eq!(url("http://h/app/vuln/").as_deref(), Ok("/app/vuln/"));
    assert_eq!(
        url("http://h/app").as_deref(),
        Ok("/app/"),
        "a URL path is a directory"
    );
    assert_eq!(url("http://h").as_deref(), Ok("/"));
    assert_eq!(url("http://h/a%20b/?q=1").as_deref(), Ok("/a%20b/"));
    let target = directory_of_target;
    assert_eq!(target("/app/vuln/index?x=1").as_deref(), Ok("/app/vuln/"));
    assert_eq!(target("/app/vuln/").as_deref(), Ok("/app/vuln/"));
    assert_eq!(target("/index.html").as_deref(), Ok("/"));
    assert_eq!(target("http://h:8080/a/b/c?q=/z#f").as_deref(), Ok("/a/b/"));
    assert_eq!(target("/a/r?u=https://x/y").as_deref(), Ok("/a/"));
    assert_eq!(target("http://h/a/r?u=https://x/y").as_deref(), Ok("/a/"));
    assert!(target("http://h").is_err(), "an authority is no path");
    assert!(target("*").is_err());
    assert!(target("host:443").is_err());
    assert!(
        target("/a b/c").is_err(),
        "a space cannot be in a request line"
    );
    assert!(target("/\u{e9}/c").is_err(), "nor can a byte over 127");
    assert!(target(&format!("/{}/c", "a".repeat(MAX_DIR_BYTES))).is_err());
}

#[test]
fn the_names_are_written_as_the_last_path_segment_and_nothing_else_moves() {
    let built = built(
        "/app/vuln/",
        &["admin", "api/v1", ".git/HEAD", "a b?c"],
        &[],
        2,
    )
    .expect("built");
    assert_eq!(built.positions.len(), 1);
    assert_eq!(built.shape.total(), 4);
    assert_eq!(built.target.listed, "GET /app/vuln/");
    let at = |name: &str| {
        let message = built
            .positions
            .build(&built.target.request, None, &[(0, name.as_bytes())])
            .expect("written");
        target_of(&message)
    };
    assert_eq!(at("admin"), "/app/vuln/admin");
    assert_eq!(at("api/v1"), "/app/vuln/api/v1");
    assert_eq!(at(".git/HEAD"), "/app/vuln/.git/HEAD");
    let odd = at("a b?c");
    assert!(odd.starts_with("/app/vuln/a"), "{odd}");
    assert!(!odd.contains(' ') && !odd.contains('?'), "escaped: {odd}");
    // The baseline is the made-up names, in order, each one written the same
    // way, and the request itself is a GET with a Host.
    assert_eq!(built.content.originals.len(), 2);
    let expected = names(7, 2);
    for (message, name) in built.content.originals.iter().zip(&expected) {
        assert_eq!(target_of(message), format!("/app/vuln/{name}"));
    }
    let Message::Request { request, body } = &built.content.originals[0] else {
        panic!("not a request");
    };
    assert!(body.is_none());
    assert_eq!(request.headers.get(b"host"), Some(&b"app.example.test"[..]));
}

#[test]
fn the_host_header_names_a_port_that_is_not_the_default() {
    let mut other = destination(8080);
    let request = request("/", &other, now());
    assert_eq!(
        request.headers.get(b"host"),
        Some(&b"app.example.test:8080"[..])
    );
    other.host = "::1".to_owned();
    other.port = 80;
    let request = super::request("/", &other, now());
    assert_eq!(request.headers.get(b"host"), Some(&b"[::1]"[..]));
}

#[test]
fn known_names_are_left_out_and_say_how_many() {
    let built = built(
        "/app/",
        &["admin", "login", "api/", "api/v1", "backup.zip"],
        &["login", "api"],
        2,
    )
    .expect("built");
    assert_eq!(
        built.left_out, 2,
        "login, and api/ (a trailing slash is not a different name)"
    );
    let left: Vec<String> = built.lists[0]
        .iter()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    assert_eq!(left, ["admin", "api/v1", "backup.zip"]);
    assert_eq!(built.shape.total(), 3);
    let none = built_all_known();
    assert!(matches!(none, Err(BuildError::NothingLeft(dir)) if dir == "/app/"));
}

fn built_all_known() -> Result<Built, BuildError> {
    built("/app", &["admin", "login"], &["admin", "login"], 2)
}

#[test]
fn a_directory_that_is_not_a_path_is_refused_and_a_list_may_be_empty_of_text() {
    assert!(matches!(
        built("app/", &["a"], &[], 2),
        Err(BuildError::Directory(_))
    ));
    assert!(matches!(
        built("/a b/", &["a"], &[], 2),
        Err(BuildError::Directory(_))
    ));
    // Bytes that are not text are never "known".
    let known: BTreeSet<String> = ["x".to_owned()].into();
    let made = build(Inputs {
        flow: None,
        destination: destination(80),
        dir: "/",
        list: vec![vec![0xff, 0x00], b"x".to_vec()],
        known: &known,
        seed: 1,
        baseline: 2,
        now: now(),
    })
    .expect("built");
    assert_eq!(made.lists[0], vec![vec![0xff, 0x00]]);
}

#[test]
fn the_match_text_names_the_rule_and_keeps_the_users() {
    assert!(rule_text(None).starts_with("content: "));
    assert!(rule_text(Some("res.body:\"x\"")).ends_with("; and res.body:\"x\""));
}
