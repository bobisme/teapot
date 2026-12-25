//! CLI tests of `token edit|sign --apply FLOW` (bn-2r2w, M6.5, plan 9.14):
//! the plan, the confirmation, one send at the testbed's planted JWT rows
//! (a correct verifier and one that never checks the signature), the
//! request count at the peer, the child flow, the job and the audit, the
//! original flow unchanged, the byte range (only the chosen token's bytes
//! differ from the flow's request as a replay sends it), every refusal
//! before a send, an off-scope target and a stopped engine, and one run
//! over an engine logging at `trace` after which no made token, key or
//! taken token is in any output, log, audit row, export or file written.
//!
//! The commands' surface is bn-2znx's (`m6_5_token_edit.rs`); the helpers
//! are `token attack`'s (`m6_5_token_attack.rs`). Local testbed only.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Output;

use serde_json::{Value, json};
use teapot_core::token::sign::{self, Change, Signing, Target as Part};
use teapot_testbed::endpoints::app::challenge::FIXED_NOW;
use teapot_testbed::endpoints::app::jwt::{self, PUBLIC_TEST_STRONG_SECRET};
use teapot_testbed::endpoints::app::state;

use crate::exit_codes::{code, stderr, stdout};
use crate::m6_5_token::{assert_not_stored, files_under, token};
use crate::m6_5_token_attack::{import, key_arg, reference, seen, tb};
use crate::macros_run::World;

const ADMIN: &str = r#"/role="admin""#;

/// A user's token from the row's secret; `sub` keeps tokens of two tests
/// apart (a token once applied is masked for the engine's life).
fn user_token(sub: &str) -> String {
    jwt::issue(PUBLIC_TEST_STRONG_SECRET, sub, "user", FIXED_NOW)
}

/// What `token edit` (no key) or `token sign` (a key) makes of `t`.
fn made(t: &str, set: &[&str], key: Option<&str>) -> String {
    let changes: Vec<Change<'_>> = set
        .iter()
        .enumerate()
        .map(|(n, text)| Change::set(Part::Claims, text, n + 1).expect("change"))
        .collect();
    sign::make(t, &changes, key.map(|key| Signing { alg: None, key }))
        .expect("made")
        .text
}

fn key_file(w: &World) -> String {
    w.secret_file("strong-secret", PUBLIC_TEST_STRONG_SECRET);
    format!("@{}", w.root().join("strong-secret").display())
}

fn reason(v: &Value) -> &str {
    v["error"]["reason"].as_str().unwrap_or_default()
}

/// Where `needle` first is in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The raw request heads the testbed read whose request line holds `path`.
fn heads(w: &World, path: &str) -> Vec<Vec<u8>> {
    w.testbed()
        .recorder()
        .connections()
        .into_iter()
        .flat_map(|c| c.heads)
        .filter(|h| {
            let line = h.split(|b| *b == b'\n').next().unwrap_or_default();
            find(line, path.as_bytes()).is_some()
        })
        .collect()
}

/// `sent` is `base` with exactly one copy of `old` replaced by `new`, and
/// every other byte the same (the byte-range invariant).
fn one_range_changed(base: &[u8], sent: &[u8], old: &str, new: &str) {
    let at = find(base, old.as_bytes()).expect("the token in the base head");
    assert!(
        find(&base[at + old.len()..], old.as_bytes()).is_none(),
        "the base head holds the token once"
    );
    let mut want = base[..at].to_vec();
    want.extend_from_slice(new.as_bytes());
    want.extend_from_slice(&base[at + old.len()..]);
    assert!(
        sent == want.as_slice(),
        "the sent head differs from the replayed one outside the token's range:\nsent {}\nwant {}",
        String::from_utf8_lossy(sent),
        String::from_utf8_lossy(&want)
    );
}

/// `args` with `--json`: the exit and the envelope; the output kept.
fn call(w: &World, outputs: &mut Vec<(String, Output)>, args: &[&str]) -> (i32, Value) {
    let mut all = args.to_vec();
    all.push("--json");
    let out = w.run(&all);
    let text = if matches!(code(&out), 0 | 3) {
        stdout(&out)
    } else {
        stderr(&out)
    };
    let value = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .and_then(|l| serde_json::from_str(l).ok())
        .unwrap_or(Value::Null);
    let exit = code(&out);
    outputs.push((args.join(" "), out));
    (exit, value)
}

/// The flow `flows show` names, the fields a send must not change.
fn stored(w: &World, id: u64) -> Value {
    let v = w.flow(id);
    v["flow"].clone()
}

/// The plan of the admin edit of `flow`: where it goes, the token's place
/// and the change, and no token form.
fn a_plan(w: &World, plan: &Value, flow: u64, path: &str) {
    let a = &plan["token"]["applied"];
    assert_eq!(a["outcome"], "planned", "{plan:#}");
    assert_eq!(a["sent"], 0);
    assert_eq!(a["flow"], flow);
    assert_eq!(a["occurrence"], 1);
    assert_eq!(a["location"], "request header authorization");
    assert_eq!(a["method"], "GET");
    assert_eq!(a["path"], path);
    assert_eq!(a["destination"], w.tb_origin());
    assert_eq!(
        plan["token"]["changes"],
        json!([
            {"part": "claims", "op": "set", "path": "/role", "by": "you"}
        ])
    );
    assert!(plan["token"].get("token").is_none(), "{plan:#}");
    assert_eq!(plan["token"]["claims"], Value::Null);
}

#[test]
fn one_send_judged_by_the_row_and_no_secret_is_written_anywhere() {
    let w = World::with_log(&[], Some("trace"));
    let key = key_file(&w);
    let t = user_token("alice-2r2w");
    let path = "/app/jwt/no-sig-control/admin";
    let flow = reference(&w, "no-sig-control", "admin", &t);
    let id = flow.to_string();
    let prefix = format!("GET {path}");
    let mut outputs: Vec<(String, Output)> = Vec::new();

    // The plan: everything the send would do, and nothing sent.
    let sign_args = [
        "token", "sign", "--apply", &id, "--set", ADMIN, "--key", &key,
    ];
    let mut plan_args = sign_args.to_vec();
    plan_args.push("--plan");
    let (exit, plan) = call(&w, &mut outputs, &plan_args);
    assert_eq!(exit, 0, "{plan:#}");
    a_plan(&w, &plan, flow, path);
    assert_eq!(seen(&w, &prefix), 0, "the plan sent nothing");
    // The text form too.
    let out = w.run(&plan_args);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    outputs.push(("plan text".to_owned(), out));
    // The flow as stored, read once the plan registered its token.
    let before = stored(&w, flow);

    // No --yes, no terminal: refused, nothing sent, no job.
    let (exit, refused) = call(&w, &mut outputs, &sign_args);
    assert_eq!(exit, 1, "{refused:#}");
    assert_eq!(reason(&refused), "confirmation-required", "{refused:#}");
    // A line that lacks only the key is not offered as one to run (bn-2tajq).
    let only_key = ["token", "sign", "--apply", &id, "--key", &key];
    let (exit, refused) = call(&w, &mut outputs, &only_key);
    assert_eq!(exit, 1, "{refused:#}");
    let error = &refused["error"];
    assert!(error["fix"].is_null(), "{refused:#}");
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("` (credentials and secret values are redacted"),
        "{message}"
    );
    assert_eq!(seen(&w, &prefix), 0);
    assert!(w.jobs().iter().all(|j| j.kind != "token-apply"));

    // The flow's request as a replay sends it: the base of the byte range.
    let (exit, replayed) = call(
        &w,
        &mut outputs,
        &["flows", "replay", &id, "--session", "none", "--yes"],
    );
    assert_eq!(exit, 0, "{replayed:#}");
    assert_eq!(seen(&w, &prefix), 1);
    let base = heads(&w, path).pop().expect("the replayed head");

    // Signed with the row's secret: the correct verifier takes it.
    let accepted = state::counter("jwt_no_sig_control_admin");
    let mut yes = sign_args.to_vec();
    yes.push("--yes");
    let (exit, sent) = call(&w, &mut outputs, &yes);
    assert_eq!(exit, 0, "{sent:#}");
    let a = &sent["token"]["applied"];
    assert_eq!(a["outcome"], "sent", "{sent:#}");
    assert_eq!(a["sent"], 1);
    assert_eq!(a["status"], 200);
    assert_eq!(a["state"], "completed");
    assert_eq!(seen(&w, &prefix), 2, "exactly one more request");
    assert_eq!(state::counter("jwt_no_sig_control_admin"), accepted + 1);
    let signed = made(&t, &[ADMIN], Some(PUBLIC_TEST_STRONG_SECRET));
    let sent_head = heads(&w, path).pop().expect("the applied head");
    one_range_changed(&base, &sent_head, &t, &signed);
    // The child flow, the job, the audit; the original as it was.
    let child = a["sent_flow"].as_u64().expect("sent flow");
    let shown = stored(&w, child);
    assert_eq!(shown["parent"], flow, "{shown:#}");
    assert_eq!(shown["origin"], "replay", "{shown:#}");
    assert!(shown.to_string().contains("token-apply"), "{shown:#}");
    assert_eq!(stored(&w, flow), before, "the original flow is unchanged");
    let job = a["job"].as_u64().expect("job");
    let jobs = w.jobs_of("token-apply", 1);
    assert!(jobs.iter().any(|j| j.id == job), "{jobs:?}");
    let audit = w.audited("token.sign", 1);
    assert!(audit.iter().any(|e| e.command == "token.sign"), "{audit:?}");

    // Edited and unsigned: the correct verifier refuses it (sent, 401).
    let (exit, unsigned) = call(
        &w,
        &mut outputs,
        &["token", "edit", "--apply", &id, "--set", ADMIN, "--yes"],
    );
    assert_eq!(exit, 0, "{unsigned:#}");
    assert_eq!(unsigned["token"]["applied"]["outcome"], "sent");
    assert_eq!(unsigned["token"]["applied"]["status"], 401);
    assert_eq!(seen(&w, &prefix), 3);
    let edited = made(&t, &[ADMIN], None);
    one_range_changed(&base, &heads(&w, path).pop().expect("head"), &t, &edited);

    // The exports and reports of what was sent.
    let child = child.to_string();
    for args in [
        &["flows", "export", child.as_str()][..],
        &["flows", "export", child.as_str(), "--as", "raw"],
        &["flows", "show", child.as_str()],
        &["jobs", "show", &job.to_string()],
        &["jobs", "list"],
    ] {
        let out = w.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        outputs.push((args.join(" "), out));
    }

    // Nothing secret anywhere: the made tokens, the key, the token taken.
    no_secret_anywhere(
        &w,
        &outputs,
        &[&signed, &edited, PUBLIC_TEST_STRONG_SECRET],
        &t,
    );
}

/// No output shows `never` or `taken`, no file under the root but the
/// imported HAR and the key file holds `never`, and the store holds none
/// of them (the store's own grep sees `taken` in the imported header).
fn no_secret_anywhere(w: &World, outputs: &[(String, Output)], never: &[&str], taken: &str) {
    for (what, out) in outputs {
        let (so, se) = (stdout(out), stderr(out));
        for s in never.iter().chain([&taken]) {
            assert!(
                !so.contains(s) && !se.contains(s),
                "{what} shows a secret: {so}{se}"
            );
        }
    }
    let skip: [PathBuf; 2] = [w.root().join("har"), w.root().join("strong-secret")];
    let files: Vec<PathBuf> = files_under(w.root())
        .into_iter()
        .filter(|p| !skip.iter().any(|s| p.starts_with(s)))
        .collect();
    let mut seen_reference = false;
    for path in &files {
        let text = String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned();
        for s in never {
            assert!(!text.contains(s), "{} holds a secret", path.display());
        }
        seen_reference |= text.contains(taken);
    }
    assert!(
        seen_reference,
        "a grep of the store sees the imported header"
    );
    let mut marks = never.to_vec();
    marks.push(taken);
    assert_not_stored(w, &marks);
}

/// The flows of the refusals, by id: a plain one, two tokens, the token in
/// the body too, the token in a second header, the token only in the
/// answer, a token whose own `jku` is off scope. All are imported before
/// the first call: a call registers its token with the masker, so a flow
/// imported later is stored without it.
fn refusal_flows(w: &World, t: &str) -> [String; 6] {
    let url = tb(w, "/app/jwt/no-sig-control/whoami");
    let bearer = format!("Bearer {t}");
    let plain = reference(w, "no-sig-control", "whoami", t);
    let other = user_token("carol-2r2w");
    let two = crate::m6_5_token::import_tokens(w, t, &other);
    let in_body = format!("t={t}");
    let body = import(
        w,
        "POST",
        &url,
        &[("Authorization", &bearer)],
        Some(&in_body),
        "{}",
    );
    let copies = import(
        w,
        "GET",
        &url,
        &[("Authorization", &bearer), ("X-Token", t)],
        None,
        "{}",
    );
    let answer = json!({ "token": t }).to_string();
    let answered = import(w, "GET", &tb(w, "/app/jwt/rows"), &[], None, &answer);
    let jku = token(
        &json!({"alg": "HS256", "typ": "JWT", "jku": "http://elsewhere.example.test/k"}),
        &json!({"sub": "dave-2r2w", "role": "user"}),
        b"a-signature-of-enough-bytes",
    );
    let jku_bearer = format!("Bearer {jku}");
    let inherited = import(
        w,
        "GET",
        &url,
        &[("Authorization", &jku_bearer)],
        None,
        "{}",
    );
    [
        plain.to_string(),
        two,
        body.to_string(),
        copies.to_string(),
        answered.to_string(),
        inherited.to_string(),
    ]
}

#[test]
fn every_refusal_before_a_send_sends_nothing() {
    let w = World::new(&[]);
    let key = key_file(&w);
    let t = user_token("bob-2r2w");
    let [p, two, body, copies, answered, inherited] = refusal_flows(&w, &t);
    let set = ["--set", ADMIN];
    for (args, want) in [
        (
            vec!["token", "edit", &t, "--apply", &p],
            "invalid-arguments",
        ),
        (
            vec!["token", "edit", "--from", &two, "--apply", &p],
            "invalid-arguments",
        ),
        (
            vec!["token", "edit", "--from", &p, "--plan"],
            "invalid-arguments",
        ),
        (vec!["token", "edit", "--apply", &two], "ambiguous-token"),
        (vec!["token", "edit", "--apply", &body], "token-in-body"),
        (vec!["token", "edit", "--apply", &copies], "token-elsewhere"),
        (
            vec!["token", "edit", "--apply", &answered],
            "token-not-in-request",
        ),
        (
            vec!["token", "edit", "--apply", &inherited],
            "inherited-key-url-off-scope",
        ),
        (
            vec![
                "token",
                "edit",
                "--apply",
                &p,
                "--set-header",
                r#"/x5u="http://elsewhere.example.test/c""#,
            ],
            "key-url-off-scope",
        ),
        (
            vec!["token", "sign", "--apply", &p, "--key", "changeme"],
            "unmaskable-secret",
        ),
    ] {
        let mut all = args.clone();
        if !all.contains(&"--set-header") {
            all.extend(set);
        }
        // bn-2tajq: the same answer before `--yes` is asked for.
        let (exit, unconfirmed) = w.checked(&all);
        assert_eq!(exit, 1, "{all:?}: {unconfirmed:#}");
        all.push("--yes");
        let (exit, value) = w.checked(&all);
        assert_eq!(exit, 1, "{all:?}: {value:#}");
        assert_eq!(reason(&value), want, "{all:?}: {value:#}");
        assert_eq!(unconfirmed, value, "{all:?}");
        assert!(!value.to_string().contains(&t), "{value:#}");
    }
    a_confirmation_is_asked_for_a_call_that_can_work(&w, &p);
    // And the plan of a good one, against the second token of a flow.
    let (exit, value) = w.checked(&[
        "token",
        "sign",
        "--apply",
        &two,
        "--occurrence",
        "1",
        "--set",
        ADMIN,
        "--key",
        &key,
        "--plan",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["token"]["applied"]["occurrence"], 1);
    let targets = w.testbed_targets();
    assert!(
        targets.iter().all(|t| !t.contains("/app/jwt/")),
        "a refusal reached the testbed: {targets:?}"
    );
    assert!(w.jobs().iter().all(|j| j.kind != "token-apply"));
}

/// bn-1yp7x: the flow a send stores has its token masked, and every token command says so
/// and how to go on; the token given as text, or the flow it is from, still works.
#[test]
fn a_flow_whose_token_was_masked_says_so() {
    let w = World::new(&[]);
    let key = key_file(&w);
    let t = user_token("kim-1yp7x");
    let id = reference(&w, "no-sig-control", "whoami", &t).to_string();
    let edit_args = ["token", "edit", "--apply", &id, "--set", ADMIN, "--yes"];
    let (exit, sent) = w.checked(&edit_args);
    assert_eq!(exit, 0, "{sent:#}");
    let sent = sent["token"]["applied"]["sent_flow"].as_u64();
    let sent = sent.expect("the flow sent").to_string();
    w.secret_file("words", "a-word\n");
    let words = w.root().join("words").display().to_string();
    let edited = made(&t, &[ADMIN], None);
    let status = ["--accept-status", "200"];
    for args in [
        &["token", "decode", "--from", &sent][..],
        &["token", "decode", "--from", &sent, "--occurrence", "1"],
        &["token", "edit", "--from", &sent, "--set", ADMIN],
        &["token", "sign", "--apply", &sent, "--key", &key],
        &["token", "crack", "--from", &sent, "--wordlist", &words],
        &["token", "attack", &sent, status[0], status[1]],
    ] {
        let (exit, value) = w.checked(args);
        assert_eq!((exit, reason(&value)), (1, "token-masked"), "{value:#}");
        let said = value.to_string();
        assert!(
            said.contains("request header authorization is masked"),
            "{said}"
        );
        for part in edited.split('.').chain(t.split('.')) {
            assert!(!said.contains(part), "{part}: {said}");
        }
    }
    for args in [
        &["token", "decode", &edited][..],
        &["token", "decode", "--from", &id],
    ] {
        let (exit, value) = w.checked(args);
        assert_eq!(exit, 0, "{value:#}");
    }
}

/// cr-3b3odd th-257iur: what a call only looks at is not masked from then on. The mask is
/// for the life of the engine and has room for 4096 values, so a call that sends nothing
/// must leave it alone; one that sends holds every token of it, and the key.
#[test]
fn only_a_send_holds_the_tokens_and_the_key() {
    let w = World::new(&[]);
    let key = key_file(&w);
    let t = user_token("frank-2tajq");
    let id = reference(&w, "no-sig-control", "whoami", &t).to_string();
    let edit_args = ["token", "edit", "--apply", &id, "--set", ADMIN];
    let sign_args = [&["token", "sign"], &edit_args[2..], &["--key", &key]].concat();
    let attack = ["token", "attack", &id, "--accept-status", "200", "--plan"];
    for (args, exit) in [
        (edit_args.to_vec(), 1),
        (sign_args.clone(), 1),
        ([&edit_args[..], &["--plan"]].concat(), 0),
        ([&sign_args[..], &["--plan"]].concat(), 0),
        (attack.to_vec(), 0),
    ] {
        let (got, value) = w.checked(&args);
        assert_eq!(got, exit, "{args:?}: {value:#}");
    }

    let edited = made(&t, &[ADMIN], None);
    let signed = made(&t, &[ADMIN], Some(PUBLIC_TEST_STRONG_SECRET));
    // Whether a flow stored now shows `value`, a header of it.
    let is_shown = |value: &str| {
        let url = tb(&w, "/app/jwt/no-sig-control/whoami");
        let flow = import(&w, "GET", &url, &[("X-Value", value)], None, "{}");
        stored(&w, flow).to_string().contains(value)
    };
    let all = [&t, &edited, &signed, PUBLIC_TEST_STRONG_SECRET];
    for value in all {
        assert!(is_shown(value), "held after a look: {value}");
    }
    let (exit, value) = w.checked(&[&sign_args[..], &["--yes"]].concat());
    assert_eq!(exit, 0, "{value:#}");
    for value in [&t, &signed, PUBLIC_TEST_STRONG_SECRET] {
        assert!(!is_shown(value), "not held by a send: {value}");
    }
}

/// cr-3b3odd: the claims or the signature of a token on their own, and a key or a line of
/// it, look like nothing, so only the command that knows them can leave them out. They
/// stand in the flow's path here, whole or across the place where the path is cut to be
/// shown. No plan and no result has the start of one.
#[test]
fn no_answer_shows_a_token_or_a_key_in_part() {
    use teapot_core::token::attack::invalid_control;

    let w = World::new(&[]);
    let key = key_file(&w);
    let own_key = key_arg("p256-pkcs8.pem");
    let pem = std::fs::read_to_string(&own_key[1..]).expect("the key");
    let t = user_token("grace-2tajq");
    let part = |token: &str, n: usize| token.split('.').nth(n).expect("a part").to_owned();
    let edited = made(&t, &[ADMIN], None);
    let signed = made(&t, &[ADMIN], Some(PUBLIC_TEST_STRONG_SECRET));
    let invalid = invalid_control(&t).expect("a control");

    let jku = tb(&w, "/app/jwt/keys");
    let given = [
        "--accept-status",
        "200",
        "--key",
        &key,
        "--own-key",
        &own_key,
        "--jku",
        &jku,
    ];
    let command = |name: &str, id: &str| {
        let words: Vec<&str> = match name {
            "attack" => [&["token", "attack", id], &given[..]].concat(),
            "edit" => vec!["token", "edit", "--apply", id, "--set", ADMIN],
            _ => vec![
                "token", "sign", "--apply", id, "--set", ADMIN, "--key", &key,
            ],
        };
        words.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let bearer = format!("Bearer {t}");
    let mut flows = Vec::new();
    for (secret, known_to) in [
        (part(&t, 1), &["edit", "sign", "attack"][..]),
        (part(&edited, 1), &["edit", "sign"]),
        (part(&signed, 2), &["sign"]),
        (part(&invalid, 2), &["attack"]),
        (PUBLIC_TEST_STRONG_SECRET.to_owned(), &["sign", "attack"]),
        (pem.lines().nth(1).expect("a line").to_owned(), &["attack"]),
    ] {
        // The second begins 14 characters before the cut at 200.
        for before in ["x".to_owned(), "x".repeat(154)] {
            let url = tb(
                &w,
                &format!("/app/jwt/no-sig-control/whoami/{before}/{secret}"),
            );
            let headers = [("Authorization", bearer.as_str())];
            let id = import(&w, "GET", &url, &headers, None, "{}").to_string();
            assert!(
                stored(&w, id.parse().expect("id"))
                    .to_string()
                    .contains(&secret)
            );
            flows.push((id, secret[..12].to_owned(), known_to));
        }
    }
    // The plans first: a send registers the secrets, a plan must do without.
    // Each send of an attack takes a while; the first flow of one has them all.
    let attacked = flows
        .iter()
        .position(|(_, _, known_to)| !known_to.contains(&"edit"));
    let to_send = attacked.map_or(flows.len(), |at| at + 1);
    for (send, chosen) in [(false, &flows[..]), (true, &flows[..to_send])] {
        for (id, start, known_to) in chosen {
            for name in *known_to {
                for json in [false, true] {
                    let mut args = command(name, id);
                    let more = match (send, *name) {
                        (false, _) => &["--plan"][..],
                        (true, "attack") => &[],
                        (true, _) => &["--yes"],
                    };
                    args.extend(more.iter().map(|&word| word.to_owned()));
                    if json {
                        args.push("--json".to_owned());
                    }
                    let args: Vec<&str> = args.iter().map(String::as_str).collect();
                    let out = w.run(&args);
                    let said = format!("{}{}", stdout(&out), stderr(&out));
                    assert!(matches!(code(&out), 0 | 3), "{args:?}: {said}");
                    // An attack has the path only in its JSON.
                    let has_path = json || *name != "attack";
                    assert_eq!(said.contains("whoami/x"), has_path, "{args:?}: {said}");
                    assert!(!said.contains(start), "{start}: {args:?}: {said}");
                }
            }
        }
    }
}

/// cr-3b3odd th-trlur6: with no room left in the mask a send is refused, and by then it has
/// not written `--output`: the token in it would be stored as it is wherever it is used.
/// A call that sends nothing needs no room.
#[test]
fn a_full_mask_refuses_a_send_before_the_output_is_written() {
    let w = World::new(&[]);
    let key = key_file(&w);
    let t = user_token("ivan-2tajq");
    let id = reference(&w, "no-sig-control", "whoami", &t).to_string();
    let sign = |key: &str, more: &[&str]| {
        let args = [
            "token", "sign", "--apply", &id, "--set", ADMIN, "--key", key,
        ];
        w.checked(&[&args[..], more].concat())
    };
    // The mask holds a value in pieces of at most 240 bytes, and 4096 of them.
    let is_full = (0..40).any(|n| {
        let long = (0..3000).fold(String::new(), |mut long, i| {
            let _ = write!(long, "{n:02}-fill-{i:04}-of-the-mask");
            long
        });
        let name = format!("fill-{n}");
        w.secret_file(&name, &long[..60_000]);
        let long_key = format!("@{}", w.root().join(&name).display());
        let (exit, value) = sign(&long_key, &["--yes"]);
        assert!(exit == 0 || reason(&value) == "mask-full", "{value:#}");
        exit != 0
    });
    assert!(is_full, "the mask did not fill");

    let made = w.root().join("made.txt");
    let new = w.root().join("new.txt");
    std::fs::write(&made, "the old text").expect("write");
    let files = || std::fs::read_dir(w.root()).expect("list").count();
    let (before, sent) = (files(), w.testbed_targets().len());
    for file in [&made, &new] {
        let before = std::fs::read(file).ok();
        let is_as_before = || std::fs::read(file).ok() == before;
        let file = file.display().to_string();
        let edit_args = [
            "token", "edit", "--apply", &id, "--set", "/x=1", "--output", &file,
        ];
        for (exit, value) in [
            sign(&key, &["--output", &file, "--yes"]),
            w.checked(&[&edit_args[..], &["--yes"]].concat()),
        ] {
            assert_eq!((exit, reason(&value)), (2, "mask-full"), "{value:#}");
            assert!(is_as_before(), "a refused send wrote {file}");
        }
        // The plan says what it would write, and writes nothing.
        let (exit, value) = w.checked(&[&edit_args[..], &["--plan"]].concat());
        assert_eq!(exit, 0, "{value:#}");
        assert!(is_as_before(), "a plan wrote {file}");
        assert!(value["token"]["path"].is_null(), "{value:#}");
        assert!(value["advice"].to_string().contains(&file), "{value:#}");
    }
    let attack = ["token", "attack", &id, "--accept-status", "200"];
    let (exit, value) = w.checked(&attack);
    assert_eq!((exit, reason(&value)), (2, "mask-full"), "{value:#}");
    assert_eq!((files(), w.testbed_targets().len()), (before, sent));

    // Without --apply nothing is held, as nothing is sent.
    let file = made.display().to_string();
    let (exit, value) = w.checked(&["token", "sign", "--from", &id, "--key", &key, "-o", &file]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["token"]["path"].as_str(), Some(&*file), "{value:#}");
    let written = std::fs::read_to_string(&made).expect("read");
    assert_eq!(
        written,
        format!("{}\n", self::made(&t, &[], Some(PUBLIC_TEST_STRONG_SECRET)))
    );
}

/// cr-3b3odd: what is typed can hold one too: the key where the flow belongs, which the
/// refusal repeats, and a part of the token in a path of `--set`, which the plan lists.
#[test]
fn an_answer_does_not_repeat_a_secret_that_was_typed_in_the_wrong_place() {
    let w = World::new(&[]);
    let key = key_file(&w);
    let secret = PUBLIC_TEST_STRONG_SECRET;
    let t = user_token("heidi-2tajq");
    let id = reference(&w, "no-sig-control", "whoami", &t).to_string();
    let signature = t.rsplit('.').next().expect("a signature");
    let set = format!("/{signature}=1");
    let attack = [
        "token",
        "attack",
        secret,
        "--accept-status",
        "200",
        "--key",
        &key,
    ];
    let sign = ["token", "sign", "--apply", secret, "--key", &key];
    // Longer than what a refusal repeats of it.
    let long = "a-long-secret-of-many-words-".repeat(6);
    w.secret_file("long-secret", &long);
    let long_key = format!("@{}", w.root().join("long-secret").display());
    let long_flow = [
        "token",
        "attack",
        &long,
        "--accept-status",
        "200",
        "--key",
        &long_key,
    ];
    let long_status = [
        "token",
        "attack",
        &id,
        "--accept-status",
        &long,
        "--key",
        &long_key,
    ];
    let long_apply = ["token", "sign", "--apply", &long, "--key", &long_key];
    for (args, exit, hidden) in [
        (long_flow.to_vec(), 1, &long[..12]),
        (long_status.to_vec(), 1, &long[..12]),
        (long_apply.to_vec(), 1, &long[..12]),
        (attack.to_vec(), 1, secret),
        ([&attack[..], &["--plan"]].concat(), 1, secret),
        (sign.to_vec(), 1, secret),
        ([&sign[..], &["--plan"]].concat(), 1, secret),
        ([&sign[..], &["--yes"]].concat(), 1, secret),
        (
            vec!["token", "edit", "--apply", &id, "--set", &set, "--plan"],
            0,
            signature,
        ),
    ] {
        for json in [&[][..], &["--json"]] {
            let args = [&args[..], json].concat();
            let out = w.run(&args);
            let said = format!("{}{}", stdout(&out), stderr(&out));
            assert_eq!(code(&out), exit, "{args:?}: {said}");
            assert!(!said.contains(hidden), "{args:?}: {said}");
            let marks = ["(withheld", "(token)", "[REDACTED]"];
            let is_marked = marks.iter().any(|mark| said.contains(mark));
            assert!(is_marked, "{args:?}: {said}");
        }
    }
}

/// cr-3b3odd th-1zizpl: the token, or its signature alone, is the host that the refusal
/// names. It is in no error, no fix and no audit row, confirmed or not.
#[test]
fn a_scope_refusal_shows_no_token_that_stands_in_the_destination() {
    let w = World::new(&[]);
    let key = key_file(&w);
    // `{}`, `{}` and a signature: valid, and a host name as well.
    let signature = "aaaaaaaaaaaaaaaa";
    let token = format!("e30.e30.{signature}");
    let bearer = format!("Bearer {token}");
    let in_host = [("Host", token.as_str())];
    let in_header = [("Authorization", bearer.as_str())];
    let flows = [
        (token.as_str(), &in_host),
        (&token, &in_header),
        (signature, &in_header),
    ]
    .map(|(host, headers)| {
        import(&w, "GET", &format!("http://{host}/"), headers, None, "{}").to_string()
    });
    for id in &flows {
        let edit = ["token", "edit", "--apply", id, "--set-header", "/x=1"];
        let sign = [
            "token", "sign", "--apply", id, "--alg", "HS256", "--key", &key,
        ];
        // Of these only the attack that is still to be confirmed is refused for the scope.
        let attack = ["token", "attack", id, "--accept-status", "200"];
        for args in [
            [&edit[..], &["--plan"]].concat(),
            [&sign[..], &["--plan"]].concat(),
            [&attack[..], &["--plan"]].concat(),
            [&attack[..], &["--methods", "all"]].concat(),
            attack.to_vec(),
        ] {
            for json in [&[][..], &["--json"]] {
                let args = [&args[..], json].concat();
                let out = w.run(&args);
                let said = format!("{}{}", stdout(&out), stderr(&out));
                assert!(!said.contains(signature), "{args:?}: {said}");
                assert!(
                    said.contains("token") && code(&out) != 2,
                    "{args:?}: {said}"
                );
            }
        }
        for args in [&edit[..], &sign] {
            for more in [&[][..], &["--json"], &["--yes"], &["--yes", "--json"]] {
                let args = [args, more].concat();
                let out = w.run(&args);
                let said = format!("{}{}", stdout(&out), stderr(&out));
                assert_eq!(code(&out), 4, "{args:?}: {said}");
                assert!(!said.contains(signature), "{args:?}: {said}");
                if !more.contains(&"--yes") {
                    assert!(said.contains("out-of-scope"), "{args:?}: {said}");
                }
            }
        }
    }
    for command in ["token.edit", "token.sign"] {
        let rows = format!("{:?}", w.audited(command, 18));
        assert!(!rows.contains(signature), "{rows}");
    }
}

/// bn-2tajq: the file of `--output` is checked and not written before the yes.
fn a_confirmation_is_asked_for_a_call_that_can_work(w: &World, flow: &str) {
    let made = w.root().join("made.txt");
    let nowhere = w.root().join("nowhere/made.txt");
    // cr-3b3odd th-28smmf: a file cannot have a name that ends in a slash.
    let no_file = w.root().join("nowhere/");
    let with = |file: &std::path::Path| {
        let file = file.display().to_string();
        w.checked(&[
            "token", "edit", "--apply", flow, "--set", ADMIN, "--output", &file,
        ])
    };
    for file in [&nowhere, &no_file] {
        let (exit, value) = with(file);
        assert_eq!(exit, 2, "{value:#}");
        assert_eq!(reason(&value), "token-write-failed", "{value:#}");
    }
    let (exit, value) = with(&made);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(reason(&value), "confirmation-required", "{value:#}");
    assert!(!made.exists());
}

#[test]
fn a_redirect_an_off_scope_target_and_no_engine_send_nothing_further() {
    let w = World::new(&[]);
    let key = key_file(&w);
    let t = user_token("erin-2r2w");
    let redirect = reference(&w, "no-sig-control", "redirect", &t);
    let admin = reference(&w, "no-sig-control", "admin", &t);
    let call = |flow: u64, yes: &[&str]| {
        let flow = flow.to_string();
        let args = [
            "token", "sign", "--apply", &flow, "--set", ADMIN, "--key", &key,
        ];
        w.checked(&[&args, yes].concat())
    };
    let apply = |flow| call(flow, &["--yes"]);
    // A redirect: its 302, and the landing page never asked.
    let (exit, value) = apply(redirect);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["token"]["applied"]["status"], 302, "{value:#}");
    assert_eq!(state::counter("jwt_landing"), 0);
    assert_eq!(w.testbed_targets().len(), 1, "{:?}", w.testbed_targets());

    // The target out of scope: blocked, nothing written. Not to be confirmed either.
    let (exit, value) = w.json(&["scope", "remove", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = call(admin, &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(reason(&value), "out-of-scope", "{value:#}");
    assert!(!value.to_string().contains(&t), "{value:#}");
    let (exit, value) = apply(admin);
    assert_eq!(exit, 4, "{value:#}");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("blocked: nothing was sent")),
        "{value:#}"
    );
    assert!(!value.to_string().contains(&t), "{value:#}");
    assert_eq!(w.testbed_targets().len(), 1, "{:?}", w.testbed_targets());
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");

    // A stopped engine sends nothing: --apply needs one, and the CLI's
    // own process never sends. (A stop during the send is the lab's
    // `a_stop_or_a_spent_pass_sends_nothing`; `teapot stop` is one-shot.)
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    for yes in [&[][..], &["--yes"]] {
        let (exit, value) = call(admin, yes);
        assert_eq!(exit, 2, "{value:#}");
        assert_eq!(reason(&value), "engine-not-running", "{value:#}");
    }
    // Without --apply the same edit still works offline.
    let (exit, value) = w.json(&[
        "token",
        "edit",
        "--from",
        &admin.to_string(),
        "--set",
        ADMIN,
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(w.testbed_targets().len(), 1, "{:?}", w.testbed_targets());
}

/// bn-2r2w review cr-1z5kn3 (th-1yibrv): the old token still in the body,
/// its dots percent-encoded twice (the reviewer's reproducer), the whole
/// token in base64, in base64 twice or in base64 wrapped every 8
/// characters (round 2), is found before any send, by `token edit --apply`,
/// `token sign --apply` and `token attack` alike (one shared search), and
/// the peer sees no request.
#[test]
fn an_encoded_copy_in_the_body_is_refused_before_any_send() {
    let w = World::new(&[]);
    let key = key_file(&w);
    let t = user_token("erin-2r2w");
    let url = tb(&w, "/app/jwt/no-sig-control/whoami");
    let bearer = format!("Bearer {t}");
    let form = [
        ("Authorization", bearer.as_str()),
        ("Content-Type", "application/x-www-form-urlencoded"),
    ];
    let b64 = |b: &[u8]| teapot_core::codec_text::b64::encode(b, false, 1 << 16).expect("b64");
    let once = b64(t.as_bytes());
    // Review round 2: base64 twice, and base64 with a line break every 8
    // characters.
    let twice = b64(once.as_bytes());
    let wrapped = once
        .as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).expect("ascii"))
        .collect::<Vec<_>>()
        .join("\r\n");
    let chunked = once
        .as_bytes()
        .chunks(8)
        .map(|c| {
            c.iter().fold(String::new(), |mut out, b| {
                let _ = write!(out, "%{b:02X}");
                out
            })
        })
        .collect::<Vec<_>>()
        .join("\x0c");
    // Every flow imported before the first call (see `refusal_flows`).
    let flows: Vec<(String, String)> = [
        ("dots %252E", format!("token={}", t.replace('.', "%252E"))),
        ("base64", format!("token={once}")),
        ("base64 twice", format!("token={twice}")),
        ("base64 wrapped", format!("token={wrapped}")),
        // Review round 4: base64 in chunks of 8, each percent-encoded,
        // joined by form feed.
        (
            "percent chunks joined by form feed",
            format!("token={chunked}"),
        ),
    ]
    .into_iter()
    .map(|(what, body)| {
        let id = import(&w, "POST", &url, &form, Some(&body), "{}");
        (what.to_owned(), id.to_string())
    })
    .collect();
    for (what, id) in &flows {
        for args in [
            vec!["token", "edit", "--apply", id, "--set", ADMIN, "--yes"],
            vec![
                "token", "sign", "--apply", id, "--set", ADMIN, "--key", &key, "--yes",
            ],
            vec![
                "token",
                "attack",
                id,
                "--accept-status",
                "200",
                "--methods",
                "all",
                "--yes",
            ],
        ] {
            let (exit, value) = w.checked(&args);
            assert_eq!(exit, 1, "{what}: {args:?}: {value:#}");
            assert_eq!(
                reason(&value),
                "token-in-body",
                "{what}: {args:?}: {value:#}"
            );
            assert!(!value.to_string().contains(&t), "{value:#}");
        }
    }
    let targets = w.testbed_targets();
    assert!(
        targets.iter().all(|t| !t.contains("/app/jwt/")),
        "a refusal reached the testbed: {targets:?}"
    );
    assert!(
        w.jobs()
            .iter()
            .all(|j| j.kind != "token-apply" && j.kind != "token-attack"),
        "a job started"
    );
}
