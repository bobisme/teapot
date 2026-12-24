//! bn-13yf: an error message that quotes a typed argument never echoes a
//! credential the operator typed: a URL's user information, a value under a
//! sensitive name (`token=`), a secret-formatted value under a neutral name
//! (an AWS key as `ref=`), or a header or `--set` value under any name.
//!
//! Each path plants markers of its own and looks for them in every surface:
//! the JSON envelope, the text output (standard output and error), the audit
//! log, the job rows and the engine's logs.
//!
//! Over a real engine (`macros_run::World`: a project in a temporary
//! directory, private HOME, loopback only, the testbed in scope).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::macros_run::World;

/// The user information, `token=` value and AWS key of one path.
struct Marks {
    user: String,
    pass: String,
    token: String,
    key: String,
}

impl Marks {
    /// `path` is a short word; `tag` four capitals, for the AWS key
    /// (`AKIA` and sixteen capitals or digits).
    fn of(path: &str, tag: &str) -> Self {
        assert_eq!(tag.len(), 4, "{tag}");
        Self {
            user: format!("TESTMARKER-13yf-{path}-u"),
            pass: format!("TESTMARKER-13yf-{path}-p"),
            token: format!("TESTMARKER-13yf-{path}-t"),
            key: format!("AKIA13YF{tag}Q7Z3X9W2"),
        }
    }

    /// A URL that carries all three: user information, a sensitive query
    /// value and the AWS key under the neutral name `ref`.
    fn url(&self, origin: &str) -> String {
        let host = origin.trim_start_matches("http://");
        format!(
            "http://{}:{}@{host}/app/p?token={}&ref={}",
            self.user, self.pass, self.token, self.key
        )
    }

    fn all(&self) -> [&str; 4] {
        [&self.user, &self.pass, &self.token, &self.key]
    }
}

/// Every file under `dir`, recursively.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() && !path.is_symlink() {
            out.extend(files_under(&path));
        } else if path.is_file() {
            out.push(path);
        }
    }
    out
}

/// Every row of the `jobs` table, every column, as text.
fn job_table(world: &World) -> String {
    let conn = world.store();
    let mut st = conn.prepare("SELECT * FROM jobs").expect("jobs");
    let columns = st.column_count();
    let mut out = String::new();
    let mut q = st.query([]).expect("query");
    while let Some(row) = q.next().expect("row") {
        for c in 0..columns {
            let _ = write!(out, "{:?}|", row.get_ref(c).expect("cell"));
        }
        out.push('\n');
    }
    out
}

/// The markers of `marks` (and `more`) found in `text`.
fn found<'a>(marks: &'a Marks, more: &[&'a str], text: &str) -> Vec<&'a str> {
    marks
        .all()
        .into_iter()
        .chain(more.iter().copied())
        .filter(|m| text.contains(m))
        .collect()
}

/// Runs `args` as JSON and as text; asserts no marker is in either, and
/// returns the exit code and the envelope.
fn refused_clean(world: &World, marks: &Marks, more: &[&str], args: &[&str]) -> (i32, Value) {
    let (exit, json) = world.json(args);
    let out = world.run(args);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(exit, 0, "{args:?} should fail: {json:#}");
    let leaked = found(marks, more, &format!("{json}\n{text}"));
    assert!(
        leaked.is_empty(),
        "{args:?} echoed {leaked:?}:\njson {json:#}\ntext {text}"
    );
    (exit, json)
}

/// No marker in the audit log, the job rows or the engine's logs.
fn stored_clean(world: &World, marks: &Marks, more: &[&str]) {
    let audit = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    let leaked = found(marks, more, &audit);
    assert!(leaked.is_empty(), "the audit log holds {leaked:?}: {audit}");
    let jobs = job_table(world);
    let leaked = found(marks, more, &jobs);
    assert!(leaked.is_empty(), "the job rows hold {leaked:?}: {jobs}");
    crate::engine_log::settled(|| world.json(&["proxy", "status"]).1);
    for path in files_under(&world.root().join("state/teapot/logs")) {
        let text = String::from_utf8_lossy(&std::fs::read(&path).expect("read")).into_owned();
        let leaked = found(marks, more, &text);
        assert!(leaked.is_empty(), "{} holds {leaked:?}", path.display());
    }
}

/// `requests send` refuses a URL with user information and names it in
/// the error ("is not a URL teapot can send to"): as recorded, never as
/// typed. A `--set` or `-H` that does not parse is named by its point or
/// header name, its value withheld whatever the name.
#[test]
fn a_send_error_never_echoes_the_typed_url_or_edit_values() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let m = Marks::of("send", "SEND");
    let (_, json) = refused_clean(
        &world,
        &m,
        &[],
        &["requests", "send", "GET", &m.url(&tb), "--session", "none"],
    );
    assert_eq!(json["error"]["reason"], "invalid-url", "{json:#}");
    let message = json["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("user information") && message.contains("/app/p?token="),
        "the message still says what is wrong and where: {json:#}"
    );

    // Edit arguments that do not parse: a neutral-named value of each kind.
    let e = Marks::of("edit", "EDIT");
    let set_value = "TESTMARKER-13yf-edit-set-n";
    let header_value = "TESTMARKER-13yf-edit-hdr-n";
    let good = format!("{tb}/app/p");
    for edit in [
        vec!["--set".to_owned(), format!("jsn:ref={set_value}")],
        vec!["--set".to_owned(), format!("jsn:ref={}", e.key)],
        vec!["--set".to_owned(), format!("path:/a?{set_value}")],
        vec!["-H".to_owned(), format!("X-Thing {header_value}")],
        vec!["-H".to_owned(), format!("X Thing: {header_value}")],
    ] {
        let mut args = vec!["requests", "send", "GET", &good, "--session", "none"];
        args.extend(edit.iter().map(String::as_str));
        let (_, json) = refused_clean(&world, &e, &[set_value, header_value], &args);
        assert_eq!(
            json["error"]["reason"], "invalid-edit",
            "{args:?}: {json:#}"
        );
    }
    stored_clean(&world, &m, &[]);
    stored_clean(&world, &e, &[set_value, header_value]);
}

/// `flows race` quotes its `--success` rule, its `--session` and its
/// `--macro` name when they are wrong: recorded, never as typed.
#[test]
fn a_race_error_never_echoes_a_typed_credential() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let m = Marks::of("race", "RACE");
    let url = m.url(&tb);
    let rule = format!("res.header:location={url} nonsense((");
    refused_clean(
        &world,
        &m,
        &[],
        &[
            "flows",
            "race",
            "1",
            "--times",
            "2",
            "--once",
            "--success",
            &rule,
            "--yes",
        ],
    );
    refused_clean(
        &world,
        &m,
        &[],
        &[
            "flows",
            "race",
            "1",
            "--times",
            "2",
            "--session",
            &url,
            "--yes",
        ],
    );
    refused_clean(
        &world,
        &m,
        &[],
        &[
            "flows", "race", "--macro", &url, "--step", "1", "--times", "2", "--yes",
        ],
    );
    stored_clean(&world, &m, &[]);
}

/// Macro and session commands name a macro or a session that is not
/// there, or is not a name: recorded, never as typed.
#[test]
fn macro_and_session_errors_never_echo_a_typed_credential() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let mac = Marks::of("macro", "MACR");
    let url = mac.url(&tb);
    for args in [
        vec!["macros", "show", url.as_str()],
        vec!["macros", "run", url.as_str(), "--session", "none", "--yes"],
    ] {
        refused_clean(&world, &mac, &[], &args);
    }
    let ses = Marks::of("session", "SESS");
    let url = ses.url(&tb);
    for args in [
        vec!["sessions", "show", url.as_str()],
        vec!["sessions", "check", url.as_str()],
        vec!["requests", "send", "GET", &tb, "--session", url.as_str()],
    ] {
        refused_clean(&world, &ses, &[], &args);
    }
    stored_clean(&world, &mac, &[]);
    stored_clean(&world, &ses, &[]);
}

/// A word the command line does not take is repeated by the parser's
/// error (clap's text and the JSON message): recorded, never as typed.
#[test]
fn a_command_line_error_never_echoes_a_typed_credential() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let m = Marks::of("clap", "CLAP");
    let url = m.url(&tb);
    let bearer = "Bearer TESTMARKER-13yf-clap-bearer";
    for args in [
        vec!["flows", "show", "1", url.as_str()],
        vec!["flows", "list", "--limit", url.as_str()],
        vec!["flows", "show", "1", bearer],
    ] {
        refused_clean(&world, &m, &["TESTMARKER-13yf-clap-bearer"], &args);
    }
    stored_clean(&world, &m, &["TESTMARKER-13yf-clap-bearer"]);
}

/// A seed URL longer than the message's cut, with the `@` of its user
/// information past the cut: recorded before it is cut, so no prefix of the
/// user information (nor the password after it) reaches the error. A
/// non-HTTP scheme parses as a URL and is refused by its scheme, which names
/// the seed.
#[test]
fn a_crawl_seed_cut_for_its_error_never_shows_its_user_information() {
    let world = World::new(&[]);
    let m = Marks::of("crawl", "CRAW");
    let user = format!("{}{}", m.user, "x".repeat(240));
    let seed = format!(
        "ftp://{user}:{}@h.test/a?token={}&ref={}",
        m.pass, m.token, m.key
    );
    let (_, json) = refused_clean(&world, &m, &[], &["crawl", "start", &seed]);
    assert_eq!(json["error"]["reason"], "bad-seed", "{json:#}");
    let message = json["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("ftp://h.test/a") && !message.contains("xxxxxxxxxx"),
        "the seed as recorded, whole: {json:#}"
    );
    stored_clean(&world, &m, &[]);
}

/// A credential header typed with no space after its colon (`Cookie:sid=v`,
/// `Set-Cookie:sid=v;Path=/`, `Authorization:v`) as a word the command line
/// does not take: the parser's error, text and JSON, withholds the value.
#[test]
fn a_command_line_error_never_echoes_a_no_space_credential_header() {
    let world = World::new(&[]);
    let m = Marks::of("hdr", "HDRS");
    let cookie = "TESTMARKER-13yf-hdr-cookie";
    let set_cookie = "TESTMARKER-13yf-hdr-setcookie";
    let auth = "TESTMARKER-13yf-hdr-auth";
    let key = "TESTMARKER-13yf-hdr-key";
    let more = [cookie, set_cookie, auth, key];
    for word in [
        format!("Cookie:sid={cookie}"),
        format!("Set-Cookie:sid={set_cookie};Path=/"),
        format!("Authorization:{auth}"),
        format!("x-api-key:{key}"),
    ] {
        refused_clean(&world, &m, &more, &["flows", "show", "1", &word]);
    }
    stored_clean(&world, &m, &more);
}

/// A `--client` value that is no client ID is quoted, cut, by the error: a
/// URL whose user information runs past the cut is recorded first, so no
/// prefix of the user information or the password reaches the error.
#[test]
fn a_client_cut_for_its_error_never_shows_its_user_information() {
    let world = World::new(&[]);
    let m = Marks::of("client", "CLNT");
    let user = format!("{}{}", m.user, "x".repeat(120));
    let client = format!("http://{user}:{}@h.test/a?token={}", m.pass, m.token);
    let (_, json) = refused_clean(
        &world,
        &m,
        &[],
        &["flows", "show", "@sel", "--client", &client],
    );
    assert_eq!(json["error"]["reason"], "invalid-client", "{json:#}");
    stored_clean(&world, &m, &[]);
}

/// An `Authorization` value of many words or parameters (Digest, AWS
/// Signature V4) typed where a name or a word goes: the parser's error and
/// a refused `sessions create` (its name is an unclassed, audited argument)
/// keep the scheme and lose every parameter, in the error and in the audit
/// log.
#[test]
fn an_authorization_value_of_many_parameters_is_withheld_whole() {
    let world = World::new(&[]);
    let m = Marks::of("authp", "AUTH");
    let more = [
        "TESTMARKER-13yf-authp-user",
        "TESTMARKER-13yf-authp-realm",
        "TESTMARKER-13yf-authp-nonce",
        "TESTMARKER-13yf-authp-resp",
        "TESTMARKER-13yf-authp-cred",
        "TESTMARKER-13yf-authp-sig",
    ];
    let digest = format!(
        "Authorization: Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"/a\", response=\"{}\"",
        more[0], more[1], more[2], more[3]
    );
    let aws = format!(
        "Proxy-Authorization: AWS4-HMAC-SHA256 Credential={}/20261203/us-east-1/s3/aws4_request, SignedHeaders=host, Signature={}",
        more[4], more[5]
    );
    for value in [&digest, &aws] {
        refused_clean(&world, &m, &more, &["flows", "show", "1", value]);
        let (_, json) = refused_clean(&world, &m, &more, &["sessions", "create", value]);
        let message = json["error"]["message"].as_str().unwrap_or_default();
        assert!(!message.contains("username="), "{json:#}");
    }
    stored_clean(&world, &m, &more);
    let audit = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    assert!(
        audit.contains("sessions"),
        "the refused create is audited: {audit}"
    );
}

/// A credential header pair in any shape (compact or pretty JSON, a space
/// before the colon, single quotes, an escaped quote, a quote never closed)
/// with a Digest or `SigV4` value, as a word the command line does not take
/// and as a refused session name (unclassed, audited): no parameter
/// reaches the error, the audit log, the jobs or the logs.
#[test]
fn a_credential_header_pair_in_any_shape_is_withheld() {
    let world = World::new(&[]);
    let m = Marks::of("pair", "PAIR");
    let more = [
        "TESTMARKER-13yf-pair-user",
        "TESTMARKER-13yf-pair-realm",
        "TESTMARKER-13yf-pair-nonce",
        "TESTMARKER-13yf-pair-resp",
        "TESTMARKER-13yf-pair-cred",
        "TESTMARKER-13yf-pair-sig",
    ];
    let digest = format!(
        "Digest username={}, realm={}, nonce={}, response={}",
        more[0], more[1], more[2], more[3]
    );
    let sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={}/20261203/us-east-1/s3/aws4_request, SignedHeaders=host, Signature={}",
        more[4], more[5]
    );
    let words = [
        format!(r#"{{"Authorization":"{digest}"}}"#),
        format!(r#"{{"Authorization" : "{digest}"}}"#),
        format!("{{\n  \"Proxy-Authorization\": \"{sigv4}\"\n}}"),
        format!("Authorization : {sigv4}"),
        format!("'Authorization': '{digest}'"),
        format!(
            r#"{{"Authorization": "Digest realm=\"{}\\\" nonce={}\", response=\"{}\""}}"#,
            more[1], more[2], more[3]
        ),
        format!(r#"{{"Authorization": "{sigv4}"#),
    ];
    for word in &words {
        refused_clean(&world, &m, &more, &["flows", "show", "1", word]);
        refused_clean(&world, &m, &more, &["sessions", "create", word]);
    }
    stored_clean(&world, &m, &more);
}

/// A header name written with JSON escapes (decoded, or failing closed when
/// it does not decode cleanly), and a Digest answer with no header name at
/// all: as a word the command line does not take and as a refused session
/// name (unclassed, audited), no parameter reaches the error, the audit
/// log, the jobs or the logs.
#[test]
fn an_escaped_header_name_or_a_bare_digest_answer_is_withheld() {
    let world = World::new(&[]);
    let m = Marks::of("esc", "ESCN");
    let more = [
        "TESTMARKER-13yf-esc-user",
        "TESTMARKER-13yf-esc-realm",
        "TESTMARKER-13yf-esc-nonce",
        "TESTMARKER-13yf-esc-resp",
    ];
    let digest = format!(
        "Digest username={}, realm={}, nonce={}, response={}",
        more[0], more[1], more[2], more[3]
    );
    let words = [
        format!(r#"{{"Authorization" : "{digest}"}}"#),
        format!(r#"{{"AUTHORIZATION":"{digest}"}}"#),
        format!(r#"{{"Proxy-Authorization": "{digest}"}}"#),
        format!(r#"{{"Auth😀rization": "{digest}"}}"#),
        format!(r#"{{"Auth\ud83drization": "{digest}"}}"#),
        format!(r#"{{"Auth\qrization": "{digest}"}}"#),
        format!(
            r#"Digest username="{}", realm="{}", nonce="{}", response="{}""#,
            more[0], more[1], more[2], more[3]
        ),
    ];
    for word in &words {
        refused_clean(&world, &m, &more, &["flows", "show", "1", word]);
        refused_clean(&world, &m, &more, &["sessions", "create", word]);
    }
    stored_clean(&world, &m, &more);
}

/// A credential split across the elements of a repeated argument with no
/// class: `flows tag 999 Bearer TOKEN` and a Digest answer word by word.
/// `flows tag` is mutating and audited: the audit log, the jobs and the
/// logs hold no part of it, and the output never echoes it.
#[test]
fn a_credential_split_across_tags_is_never_recorded() {
    let world = World::new(&[]);
    let m = Marks::of("tags", "TAGS");
    let more = [
        "TESTMARKER-13yf-tags-bearer",
        "TESTMARKER-13yf-tags-user",
        "TESTMARKER-13yf-tags-realm",
        "TESTMARKER-13yf-tags-nonce",
        "TESTMARKER-13yf-tags-resp",
    ];
    let digest_user = format!("username={},", more[1]);
    let digest_realm = format!("realm={},", more[2]);
    let digest_nonce = format!("nonce={},", more[3]);
    let digest_resp = format!("response={}", more[4]);
    for args in [
        vec!["flows", "tag", "999", "Bearer", more[0]],
        vec![
            "flows",
            "tag",
            "999",
            "Digest",
            &digest_user,
            &digest_realm,
            &digest_nonce,
            &digest_resp,
        ],
    ] {
        refused_clean(&world, &m, &more, &args);
    }
    stored_clean(&world, &m, &more);
    let audit = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    assert!(
        audit.contains("flows.tag"),
        "the tag call is audited: {audit}"
    );
}

/// A filter value the parser refuses, longer than its cut, with the `@` of
/// its user information past the cut: the parser never cuts a value that
/// could hide a credential, so no prefix of the user information or the
/// password reaches the error, the audit log, the jobs or the logs.
#[test]
fn a_filter_value_cut_for_its_error_never_shows_its_user_information() {
    let world = World::new(&[]);
    let m = Marks::of("filt", "FILT");
    let user = format!("{}{}", m.user, "x".repeat(60));
    let value = format!("http://{user}:{}@h.test/a?token={}", m.pass, m.token);
    for field in ["status", "method"] {
        let term = format!("{field}:{value}");
        refused_clean(&world, &m, &[], &["flows", "list", &term]);
    }
    stored_clean(&world, &m, &[]);
}

/// bn-13yf round 11: a `--severity`, `--min-severity` or `--state` value
/// the name parser refuses, with the `@` of its user information past the
/// parser's old 32-character cut: `findings list` and `findings export`
/// never show a prefix of the user information or the password, in the JSON
/// or the text error, the audit log, the jobs or the logs
/// (TESTMARKER-13yf-cli-severity-cut).
#[test]
fn a_severity_or_state_value_cut_for_its_error_never_shows_its_user_information() {
    let world = World::new(&[]);
    let m = Marks::of("sev", "SEVR");
    let user = format!("{}{}", m.user, "x".repeat(40));
    let value = format!("http://{user}:{}@h.test/a?token={}", m.pass, m.token);
    assert!(value.find('@').is_some_and(|at| at > 32), "{value}");
    for command in ["list", "export"] {
        for flag in ["--severity", "--min-severity", "--state"] {
            let (_, json) = refused_clean(&world, &m, &[], &["findings", command, flag, &value]);
            let reason = json["error"]["reason"].as_str().unwrap_or_default();
            assert!(reason.starts_with("bad-"), "{command} {flag}: {json:#}");
        }
    }
    stored_clean(&world, &m, &[]);
}

/// bn-13yf round 8: a bare `name: value` whose name only the Redactor's
/// full list calls sensitive (`access_key`, `auth`, `sid`, `session`), typed
/// as an extra word and as the audited, unclassed `sessions create` name:
/// withheld in the JSON and text errors, the audit log, the job rows and the
/// logs (TESTMARKER-13yf-cli-colon-name).
#[test]
fn a_bare_colon_pair_of_any_sensitive_name_is_never_echoed() {
    let lab = World::new(&[]);
    let m = Marks::of("colon", "COLN");
    let more = [
        "TESTMARKER-13yf-colon-ak",
        "TESTMARKER-13yf-colon-auth",
        "TESTMARKER-13yf-colon-sid",
        "TESTMARKER-13yf-colon-sess",
    ];
    for (name, value) in ["access_key", "auth", "sid", "session"].iter().zip(more) {
        let word = format!("{name}: {value}");
        refused_clean(&lab, &m, &more, &["flows", "show", "1", &word]);
        refused_clean(&lab, &m, &more, &["sessions", "create", &word]);
    }
    stored_clean(&lab, &m, &more);
    let audit = format!(
        "{:?}",
        teapot_store::audit::recent(&lab.store(), 1000).expect("rows")
    );
    assert!(
        audit.contains("sessions"),
        "the refused create is audited: {audit}"
    );
}

/// bn-13yf round 8: an opaque token typed as the method (`--set method:=`)
/// beside an edit that fails to apply: the JSON and the text errors name the
/// edits and never the token (TESTMARKER-13yf-cli-method).
#[test]
fn a_method_edit_is_never_echoed_when_the_edits_fail() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let m = Marks::of("method", "METH");
    let token = "TESTMARKER-13yf-method-tok.v1";
    let good = format!("{tb}/app/p");
    let set = format!("method:={token}");
    for edits in [
        vec!["--set", set.as_str(), "--set", "json:a=1"],
        vec!["--set", "json:a=1", "--set", set.as_str()],
    ] {
        let mut args = vec![
            "requests",
            "send",
            "GET",
            good.as_str(),
            "--session",
            "none",
        ];
        args.extend(edits);
        let (_, json) = refused_clean(&world, &m, &[token], &args);
        assert_eq!(json["error"]["reason"], "edit-failed", "{args:?}: {json:#}");
    }
    stored_clean(&world, &m, &[token]);
}

/// bn-13yf round 9: a quoted key with white space across lines around its
/// separator, a value on the next line, and keys over the cap (sensitive
/// word or none), typed as an extra word and as the audited, unclassed
/// `sessions create` name: withheld in the JSON and text errors, the audit
/// log, the job rows and the logs (TESTMARKER-13yf-cli-wide-key).
#[test]
fn a_quoted_key_across_lines_or_over_the_cap_is_never_echoed() {
    let lab = World::new(&[]);
    let m = Marks::of("widekey", "WIDE");
    let more = [
        "TESTMARKER-13yf-wide-nl",
        "TESTMARKER-13yf-wide-crlf",
        "TESTMARKER-13yf-wide-next",
        "TESTMARKER-13yf-wide-long",
        "TESTMARKER-13yf-wide-plain",
    ];
    let words = [
        format!("{{\"password\"\n:\n\"{}\"}}", more[0]),
        format!("{{\"token\"\r\n:\r\n\"{}\"}}", more[1]),
        format!("{{\n  \"password\":\n    \"{}\"\n}}", more[2]),
        format!("{{\"password{}\": \"{}\"}}", "x".repeat(300), more[3]),
        format!("{{\"{}\": \"{}\"}}", "plain".repeat(60), more[4]),
    ];
    for word in &words {
        refused_clean(&lab, &m, &more, &["flows", "show", "1", word]);
        refused_clean(&lab, &m, &more, &["sessions", "create", word]);
    }
    stored_clean(&lab, &m, &more);
    let audit = format!(
        "{:?}",
        teapot_store::audit::recent(&lab.store(), 1000).expect("rows")
    );
    assert!(
        audit.contains("sessions"),
        "the refused create is audited: {audit}"
    );
}

/// bn-13yf round 10: a credential header whose token is on the next line
/// (Bearer and Basic, LF and CRLF, indented or not), typed as an extra word
/// and as the `sessions create` name: no echo in the JSON or text error, the
/// audit log, the job rows or the logs (TESTMARKER-13yf-cli-header-continued).
#[test]
fn a_header_value_on_the_next_line_is_never_echoed() {
    let lab = World::new(&[]);
    let m = Marks::of("contd", "CONT");
    let more = [
        "TESTMARKER-13yf-contd-lf",
        "TESTMARKER-13yf-contd-crlf",
        "TESTMARKER-13yf-contd-indent",
        "TESTMARKER-13yf-contd-basic",
    ];
    let words = [
        format!("Authorization: Bearer\n{}", more[0]),
        format!("Authorization: Bearer\r\n{}", more[1]),
        format!("Authorization: Bearer\n    {}", more[2]),
        format!("Authorization: Basic\r\n\t{}", more[3]),
    ];
    for word in &words {
        refused_clean(&lab, &m, &more, &["flows", "show", "1", word]);
        refused_clean(&lab, &m, &more, &["sessions", "create", word]);
    }
    stored_clean(&lab, &m, &more);
}

/// bn-13yf round 10: a line printed back to its caller runs as printed, and
/// what is stored never holds it. `macros remove NAME` off a terminal is
/// refused with the fix `teapot macros remove NAME --yes`; the name is text
/// of no class and secret-shaped (no rule knows it). Standard output has the
/// runnable line with the name; the audit row has its size alone, and the
/// audit log, the job rows and the logs hold no name
/// (TESTMARKER-13yf-held-line).
#[test]
fn a_printed_line_runs_as_printed_and_the_record_holds_only_its_size() {
    const NAME: &str = "opq13yfHeld7f3a9c1e5b2d8a64e0";
    let lab = World::new(&[]);
    let m = Marks::of("held", "HELD");
    let (exit, json) = lab.json(&["macros", "remove", NAME]);
    assert_eq!(exit, 1, "{json:#}");
    assert_eq!(json["error"]["reason"], "confirmation-required", "{json:#}");
    let fix = json["error"]["fix"].as_str().expect("a runnable fix");
    assert!(
        fix.starts_with(&format!("teapot macros remove {NAME} --yes")),
        "{fix}"
    );
    let out = lab.run(&["macros", "remove", NAME]);
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains(&format!("teapot macros remove {NAME} --yes")),
        "{text}"
    );
    // The fix runs as printed: past the confirmation, to the macro lookup.
    let mut words: Vec<&str> = fix.split(' ').skip(1).collect();
    words.push("--json");
    let (_, ran) = lab.json(&words);
    assert_ne!(ran["error"]["reason"], "confirmation-required", "{ran:#}");

    let rows: Vec<Value> = lab
        .audited("macros.remove", 2)
        .into_iter()
        .filter(|e| e.command == "macros.remove")
        .map(|e| serde_json::from_str(&e.args).expect("args are JSON"))
        .collect();
    assert!(rows.len() >= 2, "{rows:?}");
    for row in &rows {
        assert_eq!(
            row["name"],
            format!("[REDACTED {} bytes]", NAME.len()),
            "{row}"
        );
    }
    stored_clean(&lab, &m, &[NAME]);
}

/// bn-13yf round 10: a script command whose three positional arguments of
/// no class take `Authorization`, `:` and a token records each as its
/// size: the audit row holds no word of it, whatever the rules would have
/// made of them joined.
#[test]
fn a_script_commands_three_positionals_leave_no_value_in_the_audit() {
    const TOKEN: &str = "OPAQUE13YFthree9c1e5b2d8a";
    const SCRIPT: &str = r#"local t = require("teapot")

t.command("acme.three", {
  summary = "Takes three words",
  mutates = true,
  level = 1,
  args = {
    { name = "a", type = "string", positional = true },
    { name = "b", type = "string", positional = true },
    { name = "c", type = "string", positional = true },
  },
}, function(args) return { ok = true } end)
"#;
    let lab = World::with_scripts(&[], &[("acme", SCRIPT)]);
    let m = Marks::of("three", "THRE");
    let (exit, json) = lab.json(&["acme", "three", "Authorization", ":", TOKEN]);
    assert_eq!(exit, 0, "{json:#}");
    let rows: Vec<Value> = lab
        .audited("acme.three", 1)
        .into_iter()
        .filter(|e| e.command == "acme.three")
        .map(|e| serde_json::from_str(&e.args).expect("args are JSON"))
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0],
        serde_json::json!({
            "a": "[REDACTED 13 bytes]",
            "b": "[REDACTED 1 bytes]",
            "c": format!("[REDACTED {} bytes]", TOKEN.len()),
        })
    );
    stored_clean(&lab, &m, &[TOKEN, "Authorization"]);
}
