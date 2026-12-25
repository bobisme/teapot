//! Lab tests of the OAuth lead rules (`teapot_engine::leads::oauth`,
//! bn-33mr9): whole authorizations planted in a store as an intercepting
//! proxy records them (the application's redirect to the identity provider,
//! the authorization request, the redirect back, the callback, the token
//! exchange), then `OAuth::run`, and the leads read back. Each case must
//! give exactly its leads, and no value (state, code, token, secret,
//! verifier) may reach a lead or a redacted findings export.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use teapot_core::flow::Headers;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::leads::oauth::{
    Capacity, MAX_AUTHS, NO_STATE_RULE, OAuth, Outcome, PKCE_RULE, TOKEN_URL_RULE,
};
use teapot_store::blob::BodyEnd;
use teapot_store::export::findings::{self as export, Approval, Format, Options, Selection};
use teapot_store::query::FlowReader;

use super::{Arc, LeadRow, ProjectDir, TURNS, World, flood_out_of_scope, world};

const APP: &str = "app.example";
const IDP: &str = "idp.example";
const CB: &str = "https%3A%2F%2Fapp.example%2Fcallback";

/// Every value a case plants that must reach no lead and no redacted
/// export.
const SECRETS: &[&str] = &[
    "STATE-MARK-5f1c",
    "CODE-MARK-7a2b",
    "VERIFIER-MARK-9d3e",
    "CHALLENGE-MARK-1b8f",
    "TOKEN-MARK-4c6a",
    "SECRET-MARK-2e7d",
];

fn scope() -> Arc<Scope> {
    Arc::new(
        Scope::from_entries(vec![
            ScopeEntry::parse(APP).expect("entry"),
            ScopeEntry::parse(IDP).expect("entry"),
        ])
        .expect("scope"),
    )
}

/// One planted flow.
struct F {
    host: &'static str,
    method: &'static str,
    target: String,
    status: u16,
    req: Vec<(&'static str, String)>,
    body: Option<(&'static str, String)>,
    location: Option<String>,
}

fn get(host: &'static str, target: impl Into<String>) -> F {
    F {
        host,
        method: "GET",
        target: target.into(),
        status: 200,
        req: Vec::new(),
        body: None,
        location: None,
    }
}

impl F {
    fn redirect(mut self, to: impl Into<String>) -> Self {
        self.status = 302;
        self.location = Some(to.into());
        self
    }

    fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.req.push((name, value.into()));
        self
    }
}

fn post_form(host: &'static str, path: &str, form: impl Into<String>) -> F {
    F {
        host,
        method: "POST",
        target: path.to_owned(),
        status: 200,
        req: Vec::new(),
        body: Some(("application/x-www-form-urlencoded", form.into())),
        location: None,
    }
}

fn post_json(host: &'static str, path: &str, json: impl Into<String>) -> F {
    F {
        body: Some(("application/json", json.into())),
        ..post_form(host, path, "")
    }
}

/// `(rule, point)` of each lead.
fn rule_points(rows: &[LeadRow]) -> BTreeSet<(String, String)> {
    rows.iter()
        .map(|l| {
            (
                l.rule.clone(),
                l.point.as_ref().map_or_else(String::new, |p| p.id.clone()),
            )
        })
        .collect()
}

fn rp(rule: &str, point: &str) -> (String, String) {
    (rule.to_owned(), point.to_owned())
}

/// `n` ordinary pairs, `x00=1&x01=1&...`, to stand before what matters.
fn filler(n: usize) -> String {
    (0..n)
        .map(|i| format!("x{i:02}=1"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Plants `flows` as flows 7, 8, ... and moves the site map's watermark past
/// them.
fn plant(w: &World, flows: Vec<F>) -> Vec<u64> {
    let mut ids = Vec::new();
    for (i, f) in flows.into_iter().enumerate() {
        let id = 7 + i64::try_from(i).expect("index");
        ids.push(u64::try_from(id).expect("id"));
        let (path, query) = f.target.split_once('?').map_or_else(
            || (f.target.clone(), None),
            |(p, q)| (p.to_owned(), Some(q.to_owned())),
        );
        let rev: String = f.host.chars().rev().collect();
        let mut req_headers = Headers::default();
        req_headers.push("Host", f.host);
        for (n, v) in &f.req {
            req_headers.push(*n, v.as_bytes().to_vec());
        }
        let mut reply_headers = Headers::default();
        if let Some(loc) = &f.location {
            reply_headers.push("Location", loc.as_bytes().to_vec());
        }
        let ctype = f.body.as_ref().map(|(t, _)| (*t).to_owned());
        let body = f.body.map(|(_, b)| b);
        let size = body.as_ref().map(|b| i64::try_from(b.len()).expect("len"));
        w.handle()
            .run_on_writer(move |conn, blobs, _, _| {
                conn.execute(
                    "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, \
                     host_rev, port, method, path, query, status, noise, req_content_type, \
                     req_size) VALUES (?1, 'complete', 'proxy', 'relayed', ?1, 'https', ?2, ?3, \
                     443, ?4, ?5, ?6, ?7, 'none', ?8, ?9)",
                    (
                        id,
                        f.host,
                        &rev,
                        f.method,
                        &path,
                        &query,
                        i64::from(f.status),
                        &ctype,
                        size,
                    ),
                )
                .expect("flow");
                let (hash, len) = body.as_ref().map_or((None, None), |body| {
                    let blobs = blobs.expect("blob store");
                    let mut writer = blobs.writer();
                    writer.write(body.as_bytes()).expect("write body");
                    let pending = writer.finish(BodyEnd::Complete).expect("finish body");
                    let stored = blobs.store(conn, pending, id).expect("store body");
                    (
                        Some(stored.hash.0.to_vec()),
                        Some(i64::try_from(stored.captured_len).expect("len")),
                    )
                });
                conn.execute(
                    "INSERT INTO messages (flow_id, kind, method, target, version, headers, \
                     raw_head, started_at, body_hash, body_captured, body_observed, \
                     body_completeness, body_delivery) VALUES (?1, 'request', ?2, ?3, \
                     X'485454502f312e31', ?4, X'', ?1, ?5, ?6, ?6, \
                     CASE WHEN ?5 IS NULL THEN NULL ELSE 'complete' END, \
                     CASE WHEN ?5 IS NULL THEN NULL ELSE 'buffered' END)",
                    (
                        id,
                        f.method.as_bytes(),
                        f.target.as_bytes(),
                        req_headers.to_blob(),
                        hash,
                        len,
                    ),
                )
                .expect("request");
                conn.execute(
                    "INSERT INTO messages (flow_id, kind, version, status, reason, headers, \
                     raw_head, started_at) VALUES (?1, 'response', X'485454502f312e31', ?2, \
                     X'', ?3, X'', ?1)",
                    (id, i64::from(f.status), reply_headers.to_blob()),
                )
                .expect("response");
                conn.execute("UPDATE sitemap_state SET watermark = ?1", [id])
                    .expect("watermark");
                teapot_store::writer::WriterJobOutcome::changed(
                    (),
                    vec![teapot_core::flow::FlowId(u64::try_from(id).expect("id"))],
                )
            })
            .expect("writer");
    }
    ids
}

#[allow(
    clippy::used_underscore_binding,
    reason = "the fixture's temp dir: its path is the project"
)]
fn rules_for(w: &World) -> OAuth {
    OAuth::new(ProjectDir::new(w._tmp.path()))
}

fn oauth_leads(w: &World) -> Vec<LeadRow> {
    w.all_leads()
        .into_iter()
        .filter(|l| l.rule.starts_with("oauth."))
        .collect()
}

/// `(rule, method, template, point)` of each lead.
fn keys(rows: &[LeadRow]) -> BTreeSet<(String, String, String, String)> {
    rows.iter()
        .map(|l| {
            (
                l.rule.clone(),
                l.method.clone(),
                l.template.clone(),
                l.point.as_ref().map_or_else(String::new, |p| p.id.clone()),
            )
        })
        .collect()
}

fn key(rule: &str, method: &str, template: &str, point: &str) -> (String, String, String, String) {
    (
        rule.to_owned(),
        method.to_owned(),
        template.to_owned(),
        point.to_owned(),
    )
}

/// Nothing a person or a program reads of the leads holds a planted value.
fn assert_masked(rows: &[LeadRow]) {
    let all = serde_json::to_string(rows).expect("json");
    for s in SECRETS {
        assert!(!all.contains(s), "{s} is in a lead: {all}");
    }
    // The text is ours and quotes no value, so the redactor has nothing to
    // mask; a mask means a sentence read as `name: value`.
    assert!(!all.contains("[REDACTED]"), "{all}");
}

fn run(w: &World) -> Outcome {
    rules_for(w).run(&w.leads, scope()).expect("run")
}

fn authorize(query: &str) -> String {
    format!("https://{IDP}/authorize?{query}")
}

/// An authorization code flow: the application's redirect to the identity
/// provider, the authorization request, the redirect back, the callback and
/// the token exchange. `state`, `pkce` (`(challenge, method)`) and the
/// exchange's form tail are the case's.
fn code_flow(state: bool, pkce: Option<&str>, exchange_tail: &str) -> Vec<F> {
    let mut q = format!("response_type=code&client_id=spa&redirect_uri={CB}&scope=openid");
    if state {
        q.push_str("&state=STATE-MARK-5f1c");
    }
    if let Some(method) = pkce {
        q.push_str("&code_challenge=CHALLENGE-MARK-1b8f");
        if !method.is_empty() {
            q.push_str("&code_challenge_method=");
            q.push_str(method);
        }
    }
    let back_state = if state { "&state=STATE-MARK-5f1c" } else { "" };
    vec![
        get(APP, "/login").redirect(authorize(&q)),
        get(IDP, format!("/authorize?{q}")).redirect(format!(
            "https://{APP}/callback?code=CODE-MARK-7a2b{back_state}"
        )),
        get(APP, format!("/callback?code=CODE-MARK-7a2b{back_state}")),
        post_form(
            IDP,
            "/token",
            format!(
                "grant_type=authorization_code&code=CODE-MARK-7a2b&redirect_uri={CB}\
                 &client_id=spa{exchange_tail}"
            ),
        ),
    ]
}

// ---- The four cases of the acceptance list ---------------------------------------------

#[test]
fn code_with_pkce_and_state_gives_no_lead() {
    let w = world();
    plant(
        &w,
        code_flow(true, Some("S256"), "&code_verifier=VERIFIER-MARK-9d3e"),
    );
    let out = run(&w);
    // Every piece was read: the request twice (the redirect to it, then
    // the request), the redirect back twice, one exchange.
    assert_eq!(
        (out.requests, out.callbacks, out.exchanges, out.raised),
        (2, 2, 1, 0),
        "{out:?}"
    );
    assert!(oauth_leads(&w).is_empty(), "{:?}", oauth_leads(&w));
}

#[test]
fn a_code_flow_without_state_gives_one_no_state_lead_for_the_whole_authorization() {
    let w = world();
    let ids = plant(
        &w,
        code_flow(false, Some("S256"), "&code_verifier=VERIFIER-MARK-9d3e"),
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/login", "query:state")]),
        "{rows:?}"
    );
    let lead = &rows[0];
    assert_eq!((lead.weight, lead.source.as_str()), (6, "cross"));
    let detail = lead.detail.to_string();
    // One authorization: the redirect back joined by the redirect URI, the
    // exchange by the code.
    assert!(
        detail.contains("Authorization in flows 7, 8, 9, 10"),
        "{detail}"
    );
    assert!(
        detail.contains("no state") && detail.contains("PKCE S256"),
        "{detail}"
    );
    assert!(detail.contains("client `spa`"), "{detail}");
    assert_eq!(lead.follow_up.as_deref(), Some("teapot flows show 7"));
    let flows = w.read({
        let id = lead.id;
        move |conn| teapot_store::leads::flows_of(conn, id).expect("flows")
    });
    assert_eq!(
        flows.iter().map(|f| f.0).collect::<Vec<_>>(),
        ids,
        "the evidence is every flow of the authorization"
    );
    assert_masked(&rows);
}

#[test]
fn an_implicit_flow_gives_one_token_in_url_lead() {
    let w = world();
    let q = format!("response_type=token&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
    plant(
        &w,
        vec![
            get(APP, "/login").redirect(authorize(&q)),
            get(IDP, format!("/authorize?{q}")).redirect(format!(
                "https://{APP}/callback#access_token=TOKEN-MARK-4c6a&token_type=Bearer\
                 &state=STATE-MARK-5f1c"
            )),
            get(APP, "/callback"),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(TOKEN_URL_RULE, "GET", "/authorize", "header:location")]),
        "{rows:?}"
    );
    let detail = rows[0].detail.to_string();
    assert!(
        detail.contains("`access_token`") && detail.contains("fragment"),
        "{detail}"
    );
    assert_masked(&rows);
}

#[test]
fn a_public_client_without_pkce_gives_one_pkce_lead() {
    let w = world();
    plant(&w, code_flow(true, None, ""));
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(PKCE_RULE, "POST", "/token", "body:code_verifier")]),
        "{rows:?}"
    );
    let detail = rows[0].detail.to_string();
    assert!(detail.contains("without PKCE"), "{detail}");
    assert!(
        detail.contains("Authorization in flows 7, 8, 9, 10")
            && detail.contains("no PKCE")
            && detail.contains("with no client authentication"),
        "{detail}"
    );
    assert_eq!(rows[0].follow_up.as_deref(), Some("teapot flows show 10"));
    assert_masked(&rows);
}

// ---- Around the four ---------------------------------------------------------------------

#[test]
fn plain_pkce_on_a_public_client_is_a_lead_and_a_confidential_client_is_not() {
    // plain, and a challenge with no method (plain by default).
    for method in ["plain", ""] {
        let w = world();
        plant(
            &w,
            code_flow(true, Some(method), "&code_verifier=VERIFIER-MARK-9d3e"),
        );
        run(&w);
        let rows = oauth_leads(&w);
        assert_eq!(
            keys(&rows),
            BTreeSet::from([key(PKCE_RULE, "POST", "/token", "body:code_verifier")]),
            "{method}: {rows:?}"
        );
        assert!(rows[0].detail.to_string().contains("plain PKCE"));
        assert_masked(&rows);
    }
    // A client secret, or Basic authentication: not a public client.
    for basic in [false, true] {
        let w = world();
        let mut flows = code_flow(
            true,
            None,
            if basic {
                ""
            } else {
                "&client_secret=SECRET-MARK-2e7d"
            },
        );
        if basic {
            let last = flows.pop().expect("exchange");
            flows.push(last.header("Authorization", "Basic U0VDUkVULU1BUkstMmU3ZA=="));
        }
        plant(&w, flows);
        run(&w);
        assert!(
            oauth_leads(&w).is_empty(),
            "basic {basic}: {:?}",
            oauth_leads(&w)
        );
    }
}

#[test]
fn unlinked_pieces_are_judged_on_what_they_show() {
    let w = world();
    plant(
        &w,
        vec![
            // A promotion code on a cart is not an authorization code.
            get(APP, "/cart?code=SPRING24"),
            // A client id alone is not an authorization request.
            get(APP, "/login?client_id=7"),
            // A callback with a code and no state, no request seen.
            get(APP, "/auth/callback?code=CODE-MARK-7a2b"),
            // An exchange with a verifier and no request to read the method
            // from: not a lead.
            post_form(
                IDP,
                "/oauth/token",
                "grant_type=authorization_code&code=OTHER&client_id=spa\
                 &code_verifier=VERIFIER-MARK-9d3e",
            ),
            // A token in a Referer.
            get(APP, "/api/me").header(
                "Referer",
                format!("https://{APP}/start?access_token=TOKEN-MARK-4c6a"),
            ),
            // A refresh grant is not a code exchange.
            post_form(
                IDP,
                "/oauth/token",
                "grant_type=refresh_token&refresh_token=TOKEN-MARK-4c6a&client_id=spa",
            ),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([
            key(NO_STATE_RULE, "GET", "/auth/callback", "query:state"),
            key(TOKEN_URL_RULE, "GET", "/api/me", "ambient:referer"),
        ]),
        "{rows:?}"
    );
    assert_masked(&rows);
}

#[test]
fn a_restart_reads_again_and_raises_nothing_twice() {
    let w = world();
    plant(&w, code_flow(false, None, ""));
    let first = run(&w);
    assert_eq!(first.raised, 2, "{first:?}");
    let again = rules_for(&w);
    let second = again.run(&w.leads, scope()).expect("run");
    assert_eq!((second.raised, second.known), (0, 2), "{second:?}");
    assert!(oauth_leads(&w).iter().all(|l| l.seen == 1));
    // Nothing new: nothing read.
    let third = again.run(&w.leads, scope()).expect("run");
    assert_eq!((third.flows, third.raised), (0, 0), "{third:?}");
    assert_eq!(again.settled(), 10);
}

#[test]
fn flows_out_of_scope_are_not_read() {
    let w = world();
    plant(&w, code_flow(false, None, ""));
    let other = Arc::new(
        Scope::from_entries(vec![ScopeEntry::parse("other.example").expect("entry")])
            .expect("scope"),
    );
    let out = rules_for(&w).run(&w.leads, other).expect("run");
    assert_eq!((out.requests, out.raised), (0, 0), "{out:?}");
}

// ---- Masking in an export -----------------------------------------------------------------

#[test]
#[allow(
    clippy::used_underscore_binding,
    reason = "the fixture's temp dir: its path is the project"
)]
fn a_promoted_oauth_lead_exports_with_codes_tokens_secrets_and_verifiers_masked() {
    let w = world();
    // A public client with plain PKCE whose flows carry every kind of
    // value: the code in the redirect back and the exchange, the verifier
    // and a token in the exchange, a token in a later URL.
    let mut flows = code_flow(true, Some("plain"), "&code_verifier=VERIFIER-MARK-9d3e");
    flows.push(get(APP, "/api/me?access_token=TOKEN-MARK-4c6a"));
    plant(&w, flows);
    run(&w);
    let rows = oauth_leads(&w);
    assert_masked(&rows);
    let pkce = rows
        .iter()
        .find(|l| l.rule == PKCE_RULE)
        .expect("the PKCE lead");
    w.leads
        .promote(pkce.id, Some("checked by hand"))
        .expect("promote");
    let reader = FlowReader::open(&ProjectDir::new(w._tmp.path())).expect("reader");
    let selection = Selection::default();
    let approval = Approval::unbound(None);
    let export = |options: &Options| {
        let (_, bytes) =
            export::export_to_bytes(&reader, Format::Json, &selection, &approval, options)
                .expect("export");
        String::from_utf8(bytes).expect("utf-8")
    };
    let redacted = export(&Options {
        bodies: true,
        ..Options::standard()
    });
    assert!(redacted.contains("/token"), "the evidence is in the export");
    // `state` is not a secret (it is in the URL by design) and stays.
    for s in SECRETS.iter().filter(|s| !s.starts_with("STATE")) {
        assert!(!redacted.contains(s), "{s} is in the export: {redacted}");
    }
    // The export did read the values: unredacted, they are there.
    let raw = export(&Options {
        redactor: None,
        bodies: true,
    });
    for s in [
        "CODE-MARK-7a2b",
        "VERIFIER-MARK-9d3e",
        "CHALLENGE-MARK-1b8f",
    ] {
        assert!(raw.contains(s), "{s} is not in the unredacted export");
    }
}

// ---- Review cr-35rlx8 round 1: each reproducer ---------------------------------------------

/// th-o70mvr: a request with state, then a redirect back with none. The
/// redirect back is a no-state lead of its own, on the flow that first
/// showed it (the identity provider's redirect).
#[test]
fn a_redirect_back_without_state_is_a_lead_whatever_its_request_sent() {
    let w = world();
    let q = format!(
        "response_type=code&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c\
         &code_challenge=CHALLENGE-MARK-1b8f&code_challenge_method=S256"
    );
    plant(
        &w,
        vec![
            get(APP, "/login").redirect(authorize(&q)),
            get(IDP, format!("/authorize?{q}"))
                .redirect(format!("https://{APP}/callback?code=CODE-MARK-7a2b")),
            get(APP, "/callback?code=CODE-MARK-7a2b"),
            post_form(
                IDP,
                "/token",
                format!(
                    "grant_type=authorization_code&code=CODE-MARK-7a2b&redirect_uri={CB}\
                     &client_id=spa&code_verifier=VERIFIER-MARK-9d3e"
                ),
            ),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/authorize", "query:state")]),
        "{rows:?}"
    );
    let detail = rows[0].detail.to_string();
    assert!(detail.contains("sent a state parameter"), "{detail}");
    assert!(detail.contains("flows 7, 8, 9, 10"), "{detail}");
    assert_masked(&rows);
}

/// th-aug1cf: a redirect back whose state is not the request's is not
/// joined to it by its redirect URI.
#[test]
fn a_redirect_back_with_another_state_is_not_grouped_by_its_redirect_uri() {
    let w = world();
    let q = format!("response_type=code&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
    plant(
        &w,
        vec![
            get(IDP, format!("/authorize?{q}")),
            get(APP, "/callback?code=CODE-MARK-7a2b&state=other"),
            post_form(
                IDP,
                "/token",
                format!(
                    "grant_type=authorization_code&code=CODE-MARK-7a2b&redirect_uri={CB}\
                     &client_id=spa"
                ),
            ),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(PKCE_RULE, "POST", "/token", "body:code_verifier")]),
        "{rows:?}"
    );
    let detail = rows[0].detail.to_string();
    assert!(
        detail.contains("Authorization in flows 8, 9:"),
        "the request (flow 7) is not in it: {detail}"
    );
}

/// th-1pk90a: a public exchange with a verifier whose request sent no
/// challenge (none, or a method alone), as a form and as JSON.
#[test]
fn a_verifier_without_a_challenge_on_its_request_is_a_pkce_lead() {
    for (method_only, json) in [(false, false), (true, false), (false, true)] {
        let w = world();
        let mut q =
            format!("response_type=code&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
        if method_only {
            q.push_str("&code_challenge_method=S256");
        }
        let exchange = if json {
            post_json(
                IDP,
                "/token",
                r#"{"grant_type":"authorization_code","code":"CODE-MARK-7a2b","client_id":"spa","code_verifier":"VERIFIER-MARK-9d3e"}"#,
            )
        } else {
            post_form(
                IDP,
                "/token",
                "grant_type=authorization_code&code=CODE-MARK-7a2b&client_id=spa\
                 &code_verifier=VERIFIER-MARK-9d3e",
            )
        };
        plant(
            &w,
            vec![
                get(IDP, format!("/authorize?{q}")).redirect(format!(
                    "https://{APP}/callback?code=CODE-MARK-7a2b&state=STATE-MARK-5f1c"
                )),
                exchange,
            ],
        );
        run(&w);
        let rows = oauth_leads(&w);
        assert_eq!(
            rule_points(&rows),
            BTreeSet::from([rp(PKCE_RULE, "body:code_verifier")]),
            "method only {method_only}, json {json}: {rows:?}"
        );
        assert!(
            rows[0]
                .detail
                .to_string()
                .contains("sent no code_challenge"),
            "{}",
            rows[0].detail
        );
        assert_masked(&rows);
    }
}

/// th-zm1ylc: a token name in another case, or percent-encoded, in a
/// Referer.
#[test]
fn a_referer_token_in_any_spelling_is_a_lead() {
    let w = world();
    plant(
        &w,
        vec![
            get(APP, "/api/a").header(
                "Referer",
                format!("https://{APP}/start?Access_Token=TOKEN-MARK-4c6a"),
            ),
            get(APP, "/api/b").header(
                "Referer",
                format!("https://{APP}/start?access%5Ftoken=TOKEN-MARK-4c6a"),
            ),
            get(APP, "/api/c?ID_TOKEN=TOKEN-MARK-4c6a"),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([
            key(TOKEN_URL_RULE, "GET", "/api/a", "ambient:referer"),
            key(TOKEN_URL_RULE, "GET", "/api/b", "ambient:referer"),
            key(TOKEN_URL_RULE, "GET", "/api/c", "query:id_token"),
        ]),
        "{rows:?}"
    );
    assert_masked(&rows);
}

/// th-1ovkm3: a 9 KiB form exchange is read and judged; one over the body
/// limit is counted, not judged.
#[test]
fn a_token_body_under_the_body_limit_is_judged_and_one_over_it_is_counted() {
    let exchange = |pad: usize| {
        post_form(
            IDP,
            "/token",
            format!(
                "grant_type=authorization_code&code=CODE-MARK-7a2b&client_id=spa\
                 &redirect_uri={CB}&padding={}",
                "a".repeat(pad)
            ),
        )
    };
    let w = world();
    plant(&w, vec![exchange(9_000)]);
    let out = run(&w);
    assert_eq!((out.exchanges, out.too_long), (1, 0), "{out:?}");
    assert_eq!(
        rule_points(&oauth_leads(&w)),
        BTreeSet::from([rp(PKCE_RULE, "body:code_verifier")])
    );
    let w = world();
    plant(&w, vec![exchange(17_000)]);
    let out = run(&w);
    assert_eq!((out.exchanges, out.too_long), (0, 1), "{out:?}");
    assert_eq!(oauth_leads(&w), Vec::new());
}

/// th-2cj852: two requests share one state, S256 then plain: the second is
/// an authorization of its own and its plain PKCE is a lead.
#[test]
fn a_second_request_with_the_same_state_keeps_its_own_pkce() {
    let w = world();
    let base = format!("response_type=code&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
    let strong = format!("{base}&code_challenge=STRONG&code_challenge_method=S256");
    let weak = format!("{base}&code_challenge=CHALLENGE-MARK-1b8f&code_challenge_method=plain");
    plant(
        &w,
        vec![
            get(IDP, format!("/authorize?{strong}")),
            get(IDP, format!("/authorize?{weak}")).redirect(format!(
                "https://{APP}/callback?code=CODE-MARK-7a2b&state=STATE-MARK-5f1c"
            )),
            post_form(
                IDP,
                "/token",
                "grant_type=authorization_code&code=CODE-MARK-7a2b&client_id=spa\
                 &code_verifier=VERIFIER-MARK-9d3e",
            ),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        rule_points(&rows),
        BTreeSet::from([rp(PKCE_RULE, "body:code_verifier")]),
        "{rows:?}"
    );
    let detail = rows[0].detail.to_string();
    assert!(
        detail.contains("plain PKCE") && detail.contains("flows 8, 9"),
        "{detail}"
    );
    assert_masked(&rows);
}

/// th-3r07wp: 64 ordinary pairs before what matters, in a query, a
/// Location, a Referer, a form and JSON.
#[test]
fn every_parameter_within_the_byte_limit_is_read() {
    let w = world();
    let f = filler(64);
    let json_keys: String = (0..64).fold(String::new(), |mut acc, i| {
        write!(acc, r#""a{i:02}":"1","#).expect("a string");
        acc
    });
    plant(
        &w,
        vec![
            // A token at pair 65 of a query, a Location and a Referer.
            get(APP, format!("/start?{f}&access_token=TOKEN-MARK-4c6a")),
            get(APP, "/go").redirect(format!(
                "https://{APP}/land#{f}&access_token=TOKEN-MARK-4c6a"
            )),
            get(APP, "/api/me").header(
                "Referer",
                format!("https://{APP}/page?{f}&access_token=TOKEN-MARK-4c6a"),
            ),
            // A state at pair 65: not a no-state request.
            get(
                IDP,
                format!(
                    "/authorize?response_type=code&client_id=spa&{}&state=STATE-MARK-5f1c",
                    filler(62)
                ),
            ),
            // grant_type at pair 65 of a form, and after 64 JSON keys that
            // sort first.
            post_form(
                IDP,
                "/token",
                format!("{f}&grant_type=authorization_code&code=c1&client_id=spa"),
            ),
            post_json(
                IDP,
                "/token2",
                format!(
                    r#"{{{json_keys}"grant_type":"authorization_code","code":"c2","client_id":"spa"}}"#
                ),
            ),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([
            key(TOKEN_URL_RULE, "GET", "/start", "query:access_token"),
            key(TOKEN_URL_RULE, "GET", "/go", "header:location"),
            key(TOKEN_URL_RULE, "GET", "/api/me", "ambient:referer"),
            key(PKCE_RULE, "POST", "/token", "body:code_verifier"),
            key(PKCE_RULE, "POST", "/token2", "body:code_verifier"),
        ]),
        "{rows:?}"
    );
    assert_masked(&rows);
}

/// th-1tozse: `OPTIONS *` has no URL of its own; its Location and Referer
/// are read all the same.
#[test]
fn an_asterisk_form_request_still_has_its_location_and_referer_read() {
    let w = world();
    let star = |f: F| F {
        method: "OPTIONS",
        target: "*".to_owned(),
        ..f
    };
    plant(
        &w,
        vec![
            star(get(APP, "")).redirect(format!(
                "https://{APP}/landing#access_token=TOKEN-MARK-4c6a"
            )),
            star(get(IDP, "")).header(
                "Referer",
                format!("https://{APP}/start?access_token=TOKEN-MARK-4c6a"),
            ),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        rule_points(&rows),
        BTreeSet::from([
            rp(TOKEN_URL_RULE, "header:location"),
            rp(TOKEN_URL_RULE, "ambient:referer"),
        ]),
        "{rows:?}"
    );
    assert_masked(&rows);
}

/// th-24y67o: a Referer over the URL limit is counted, not judged.
#[test]
fn an_oversized_referer_is_counted() {
    let w = world();
    plant(
        &w,
        vec![get(APP, "/api/me").header(
            "Referer",
            format!(
                "https://{APP}/page?access_token=TOKEN-MARK-4c6a&pad={}",
                "a".repeat(8_200)
            ),
        )],
    );
    let out = run(&w);
    assert_eq!(out.too_long, 1, "{out:?}");
    assert_eq!(oauth_leads(&w), Vec::new());
}

// ---- Review cr-35rlx8 round 2 ---------------------------------------------------------------

/// th-2cj852: `state=%00` and, with no state, `code_challenge=%00` are two
/// requests, not one seen twice: the second is a no-state lead.
#[test]
fn a_request_without_state_is_not_taken_for_one_with_a_nul_state() {
    let w = world();
    let base = format!("response_type=code&client_id=spa&redirect_uri={CB}");
    plant(
        &w,
        vec![
            get(IDP, format!("/authorize?{base}&state=%00")),
            get(APP, "/login").redirect(authorize(&format!("{base}&code_challenge=%00"))),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/login", "query:state")]),
        "{rows:?}"
    );
}

/// th-o70mvr: the identity provider's redirect back carries the state, the
/// browser's callback with the same code does not: a no-state lead on the
/// callback. One with the same code and another state is not grouped with
/// them.
#[test]
fn a_callback_with_a_known_code_and_no_state_is_still_a_lead() {
    let w = world();
    let q = format!("response_type=code&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
    plant(
        &w,
        vec![
            get(IDP, format!("/authorize?{q}")).redirect(format!(
                "https://{APP}/callback?code=CODE-MARK-7a2b&state=STATE-MARK-5f1c"
            )),
            get(APP, "/callback?code=CODE-MARK-7a2b"),
            get(APP, "/cb2?code=CODE-MARK-7a2b&state=other"),
            // The same redirect back again, identical: a repeat, nothing new.
            get(APP, "/callback?code=CODE-MARK-7a2b&state=STATE-MARK-5f1c"),
        ],
    );
    run(&w);
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/callback", "query:state")]),
        "{rows:?}"
    );
    let detail = rows[0].detail.to_string();
    assert!(detail.contains("sent a state parameter"), "{detail}");
    assert!(
        detail.contains("Authorization in flows 7, 8, 10:"),
        "the other state (flow 9) is not grouped: {detail}"
    );
    assert_masked(&rows);
}

// ---- Review cr-35rlx8 round 3 ---------------------------------------------------------------

/// Two stateful authorizations, each answered by a token-only redirect back
/// with no state, shown by the app's `/a/done` and `/b/done`.
fn two_token_callbacks(redirect_a: &str, back_a: &str, redirect_b: &str, back_b: &str) -> Vec<F> {
    let auth = |redirect: &str, st: &str| {
        get(
            IDP,
            format!(
                "/authorize?response_type=token&client_id=spa&redirect_uri={}&state={st}",
                redirect.replace(':', "%3A").replace('/', "%2F")
            ),
        )
    };
    vec![
        auth(redirect_a, "STATE-A"),
        get(APP, "/a/done").redirect(back_a.to_owned()),
        auth(redirect_b, "STATE-B"),
        get(APP, "/b/done").redirect(back_b.to_owned()),
    ]
}

/// th-3hxbma: a redirect back is a repeat only when its whole URL is the
/// same. The reviewer's reproducer (another path), then another host, port,
/// scheme, an extra parameter, and the very same URL for another
/// authorization: two `Location`s are never one, so each is a redirect back
/// of its own, and a no-state lead of its own.
#[test]
fn a_redirect_back_is_a_repeat_only_as_the_same_url_for_the_same_authorization() {
    let t = "#access_token=TOKEN-MARK-4c6a";
    let cb = |base: &str| (base.to_owned(), format!("{base}{t}"));
    let cases = [
        (
            "path",
            cb("https://app.example/cb-a"),
            cb("https://app.example/cb-b"),
        ),
        (
            "host",
            cb("https://app.example/callback"),
            cb("https://other.example/callback"),
        ),
        (
            "port",
            cb("https://app.example/callback"),
            cb("https://app.example:8443/callback"),
        ),
        (
            "scheme",
            cb("https://app.example/callback"),
            cb("http://app.example/callback"),
        ),
        (
            "extra parameter",
            cb("https://app.example/callback"),
            (
                "https://app.example/callback".to_owned(),
                format!("https://app.example/callback{t}&x=1"),
            ),
        ),
        (
            "authorization",
            cb("https://app.example/callback"),
            cb("https://app.example/callback"),
        ),
    ];
    for (what, (ra, ba), (rb, bb)) in cases {
        let w = world();
        plant(&w, two_token_callbacks(&ra, &ba, &rb, &bb));
        let out = run(&w);
        let rows = oauth_leads(&w);
        let no_state: BTreeSet<_> = keys(&rows)
            .into_iter()
            .filter(|k| k.0 == NO_STATE_RULE)
            .collect();
        assert_eq!(
            no_state,
            BTreeSet::from([
                key(NO_STATE_RULE, "GET", "/a/done", "query:state"),
                key(NO_STATE_RULE, "GET", "/b/done", "query:state"),
            ]),
            "{what}: {rows:?}"
        );
        assert_eq!(out.repeats, 0, "{what}: {out:?}");
        assert_masked(&rows);
    }
}

/// th-3hxbma: one redirect seen twice, as the identity provider's
/// `Location` and then as the browser's request, is still one redirect
/// back: one no-state lead, its flows grouped.
#[test]
fn the_location_and_the_browsers_request_of_one_redirect_are_one() {
    let w = world();
    let q = format!("response_type=code&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
    plant(
        &w,
        vec![
            get(IDP, format!("/authorize?{q}"))
                .redirect(format!("https://{APP}/callback?code=CODE-MARK-7a2b")),
            get(APP, "/callback?code=CODE-MARK-7a2b"),
        ],
    );
    let out = run(&w);
    assert_eq!(out.repeats, 1, "{out:?}");
    let rows = oauth_leads(&w);
    assert_eq!(
        keys(&rows),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/authorize", "query:state")]),
        "{rows:?}"
    );
    let detail = rows[0].detail.to_string();
    assert!(detail.contains("Authorization in flows 7, 8:"), "{detail}");
    assert_masked(&rows);
}

// ---- Review cr-35rlx8 round 4 ---------------------------------------------------------------

/// th-2zxxvk: the identity provider answers a stateful request with a
/// token-only redirect back, and the browser then requests that very URL.
/// The request has nothing of its own to link by, but it is the redirect
/// already seen: one no-state lead, both flows grouped.
#[test]
fn a_browsers_request_for_a_seen_location_joins_its_authorization() {
    let w = world();
    let q = format!("response_type=token&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
    plant(
        &w,
        vec![
            get(IDP, format!("/authorize?{q}")).redirect(format!(
                "https://{APP}/callback?access_token=TOKEN-MARK-4c6a"
            )),
            get(APP, "/callback?access_token=TOKEN-MARK-4c6a"),
        ],
    );
    let out = run(&w);
    assert_eq!(out.repeats, 1, "{out:?}");
    let rows = oauth_leads(&w);
    let no_state: Vec<_> = rows.iter().filter(|l| l.rule == NO_STATE_RULE).collect();
    assert_eq!(no_state.len(), 1, "{rows:?}");
    let detail = no_state[0].detail.to_string();
    assert!(detail.contains("Authorization in flows 7, 8:"), "{detail}");
    assert!(detail.contains("sent a state parameter"), "{detail}");
    assert_masked(&rows);
}

/// th-2zxxvk: two authorizations share a state, and each is answered by
/// the same token-only redirect back (`state` in it, no code). Its state
/// links the second to the second authorization, so it is not taken for a
/// repeat of the first. (A code is evidence too, but a code names one
/// redirect: the same code from two authorizations does not happen.)
#[test]
fn a_shared_state_keeps_two_identical_redirects_apart() {
    let w = world();
    let base = format!("response_type=token&client_id=spa&redirect_uri={CB}&state=STATE-MARK-5f1c");
    let back = format!("https://{APP}/callback#access_token=TOKEN-MARK-4c6a&state=STATE-MARK-5f1c");
    plant(
        &w,
        vec![
            get(IDP, format!("/authorize?{base}&nonce=1")).redirect(back.clone()),
            get(IDP, format!("/authorize?{base}&nonce=2")).redirect(back),
        ],
    );
    let out = run(&w);
    assert_eq!(
        (out.requests, out.callbacks, out.repeats),
        (2, 2, 0),
        "{out:?}"
    );
    let rows = oauth_leads(&w);
    assert_eq!(
        rule_points(&rows),
        BTreeSet::from([rp(TOKEN_URL_RULE, "header:location")]),
        "{rows:?}"
    );
    assert_masked(&rows);
}

// ---- Review cr-35rlx8 round 5 ---------------------------------------------------------------

/// A stateful authorization request at `/{tag}/authorize`, answered by a
/// 302 to the token-only, stateless `back`.
fn answered(tag: &str, back: &str) -> F {
    get(
        IDP,
        format!(
            "/{tag}/authorize?response_type=token&client_id=spa&redirect_uri={CB}\
             &state=STATE-{tag}"
        ),
    )
    .redirect(back.to_owned())
}

const SHARED_BACK: &str = "https://app.example/callback#access_token=TOKEN-MARK-4c6a";

/// The no-state leads, by the authorization endpoint they sit on, with the
/// flows each one's authorization holds.
fn no_state_by_endpoint(w: &World) -> Vec<(String, String)> {
    let mut got: Vec<(String, String)> = oauth_leads(w)
        .into_iter()
        .filter(|l| l.rule == NO_STATE_RULE)
        .map(|l| {
            let text = l.detail.to_string();
            let flows = text
                .split("Authorization in flows ")
                .nth(1)
                .and_then(|t| t.split(':').next())
                .unwrap_or("")
                .to_owned();
            (l.template, flows)
        })
        .collect();
    got.sort();
    got
}

/// th-1pxbfp: two stateful authorizations, each answered by its own 302
/// to the identical stateless token URL. Two `Location`s are never one: a
/// no-state lead for each.
#[test]
fn two_identical_locations_are_two_redirects_back() {
    let w = world();
    plant(
        &w,
        vec![answered("a", SHARED_BACK), answered("b", SHARED_BACK)],
    );
    let out = run(&w);
    assert_eq!((out.callbacks, out.repeats), (2, 0), "{out:?}");
    assert_eq!(
        no_state_by_endpoint(&w),
        [
            ("/a/authorize".to_owned(), "7".to_owned()),
            ("/b/authorize".to_owned(), "8".to_owned()),
        ]
    );
}

/// Round 5: two authorizations, each answered by the identical URL and each
/// followed by the browser. Each request follows one `Location` (the newest
/// not yet followed): two leads, each with its own two flows, in sequence
/// and interleaved.
#[test]
fn each_browser_request_follows_one_location() {
    // A browser sends no fragment, so the token is in the query here: the
    // Location's URL is the very one the browser asks for.
    let back = "https://app.example/callback?access_token=TOKEN-MARK-4c6a";
    let follow = || get(APP, "/callback?access_token=TOKEN-MARK-4c6a");
    let w = world();
    plant(
        &w,
        vec![answered("a", back), follow(), answered("b", back), follow()],
    );
    let out = run(&w);
    assert_eq!(out.repeats, 2, "{out:?}");
    assert_eq!(
        no_state_by_endpoint(&w),
        [
            ("/a/authorize".to_owned(), "7, 8".to_owned()),
            ("/b/authorize".to_owned(), "9, 10".to_owned()),
        ]
    );
    let w = world();
    plant(
        &w,
        vec![answered("a", back), answered("b", back), follow(), follow()],
    );
    let out = run(&w);
    assert_eq!(out.repeats, 2, "{out:?}");
    assert_eq!(
        no_state_by_endpoint(&w),
        [
            ("/a/authorize".to_owned(), "7, 10".to_owned()),
            ("/b/authorize".to_owned(), "8, 9".to_owned()),
        ]
    );
    assert_masked(&oauth_leads(&w));
}

/// bn-15xzj: the browser asks again for a stateless redirect back (a reload,
/// Back). It is the same answer, so there is no lead on `/callback`; a request
/// for a `Location` not yet followed, or with another token, is as before.
#[test]
fn a_reload_of_a_redirect_back_is_no_second_lead() {
    let back = |token: &str| format!("https://app.example/callback?access_token={token}");
    let ask = |token: &str| get(APP, format!("/callback?access_token={token}"));
    let (one, two) = ("TOKEN-MARK-4c6a", "TOKEN-MARK-9e1b");
    let w = world();
    plant(
        &w,
        vec![answered("a", &back(one)), ask(one), ask(one), ask(one)],
    );
    let out = run(&w);
    assert_eq!(out.repeats, 3, "{out:?}");
    assert_eq!(
        no_state_by_endpoint(&w),
        [("/a/authorize".to_owned(), "7, 8".to_owned())]
    );

    // A second authorization with the identical URL: its `Location` is
    // followed first, and only then is one asked for again.
    let w = world();
    plant(
        &w,
        vec![
            answered("a", &back(one)),
            ask(one),
            ask(one),
            answered("b", &back(one)),
            ask(one),
            ask(one),
        ],
    );
    let out = run(&w);
    assert_eq!(out.repeats, 4, "{out:?}");
    let leads = no_state_by_endpoint(&w);
    let endpoints: Vec<&str> = leads.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(endpoints, ["/a/authorize", "/b/authorize"], "{leads:?}");

    // Another token is another answer: judged on its own.
    let w = world();
    plant(&w, vec![answered("a", &back(one)), ask(one), ask(two)]);
    run(&w);
    let leads = no_state_by_endpoint(&w);
    let endpoints: Vec<&str> = leads.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(endpoints, ["/a/authorize", "/callback"], "{leads:?}");
}

/// The endpoints of the no-state leads.
fn no_state_endpoints(w: &World) -> Vec<String> {
    let leads = no_state_by_endpoint(w);
    leads.into_iter().map(|l| l.0).collect()
}

/// cr-26tw9r, th-1mm1yt: the URL of an earlier authorization's redirect back
/// answers a later one, whose own redirect was not seen. It is that one's
/// answer, not a reload, whatever token it holds and wherever the later one
/// said it waits.
#[test]
fn a_followed_url_that_can_answer_a_later_authorization_is_no_reload() {
    let later = |redirect: &str| {
        let query = format!("response_type=token&client_id=spa{redirect}&state=STATE-b");
        get(IDP, format!("/b/authorize?{query}"))
    };
    for name in ["access_token", "id_token", "refresh_token"] {
        let target = format!("/callback?{name}=TOKEN-MARK-4c6a");
        let ask = || get(APP, target.clone());
        let first = || answered("a", &format!("https://{APP}{target}"));
        let w = world();
        let to = format!("&redirect_uri={CB}");
        plant(&w, vec![first(), ask(), ask(), later(&to), ask(), ask()]);
        let out = run(&w);
        assert_eq!(out.repeats, 3, "{name}: a's, its reload, b's reload");
        // On the flow of the answer, in b's authorization.
        assert_eq!(
            no_state_by_endpoint(&w),
            [
                ("/a/authorize".to_owned(), "7, 8".to_owned()),
                ("/callback".to_owned(), "10, 11".to_owned()),
            ],
            "{name}"
        );

        // It does not say where it waits: the answer may be its.
        let w = world();
        plant(&w, vec![first(), ask(), later(""), ask()]);
        let out = run(&w);
        assert_eq!(out.repeats, 1, "{name}: {out:?}");
        assert_eq!(no_state_endpoints(&w), ["/a/authorize", "/callback"]);
    }
}

/// cr-26tw9r, th-1mm1yt: a later authorization that is no longer in memory,
/// or whose URL was too long to read, may be the one that is answered.
#[test]
fn a_followed_url_is_no_reload_when_a_later_authorization_may_be_unknown() {
    let ask = || get(APP, "/callback?access_token=TOKEN-MARK-4c6a");
    let back = format!("https://{APP}/callback?access_token=TOKEN-MARK-4c6a");
    // As many as fit in memory beside the first: it is a reload.
    for (others, want) in [
        (MAX_AUTHS - 1, vec!["/a/authorize"]),
        (MAX_AUTHS, vec!["/a/authorize", "/callback"]),
    ] {
        let w = world();
        let mut flows = vec![answered("a", &back), ask()];
        let elsewhere = "https%3A%2F%2Fother.example%2Fcallback";
        flows.extend((0..others).map(|i| {
            let query = format!("client_id=x&redirect_uri={elsewhere}&state=s{i}");
            get(IDP, format!("/x/authorize?response_type=token&{query}"))
        }));
        flows.push(ask());
        let ids = plant(&w, flows);
        run_all(&w, &rules_for(&w), *ids.last().expect("planted"));
        assert_eq!(no_state_endpoints(&w), want, "{others} others");
    }
    let long = format!("/b/authorize?response_type=token&pad={}", "x".repeat(9000));
    for unread in [
        get(IDP, long.clone()),
        get(APP, "/login").redirect(format!("https://{IDP}{long}")),
    ] {
        let w = world();
        plant(&w, vec![answered("a", &back), ask(), unread, ask()]);
        let out = run(&w);
        assert!(out.too_long > 0, "{out:?}");
        assert_eq!(no_state_endpoints(&w), ["/a/authorize", "/callback"]);
    }
}

// ---- Review cr-35rlx8 round 6 ---------------------------------------------------------------

/// Runs `rules` until it has read every planted flow (a run reads at most
/// `MAX_FLOWS`).
fn run_all(w: &World, rules: &OAuth, last: u64) {
    for _ in 0..100 {
        rules.run(&w.leads, scope()).expect("run");
        if rules.settled() >= last {
            return;
        }
    }
    panic!("the rules did not reach flow {last}");
}

/// th-38yyrt: a plain-PKCE authorization, then `MAX_AUTHS` unrelated
/// authorization requests, then its token exchange. The memory stays
/// bounded (the owner's decision), so the first authorization is dropped
/// and its lead is lost; the run says so: one authorization dropped, and the
/// sentence `leads status` and `leads list` show.
#[test]
fn an_authorization_dropped_from_memory_is_reported() {
    let w = world();
    let mut flows = vec![
        get(
            IDP,
            format!(
                "/authorize?response_type=code&client_id=spa&redirect_uri={CB}\
                 &state=STATE-MARK-5f1c&code_challenge=CHALLENGE-MARK-1b8f\
                 &code_challenge_method=plain"
            ),
        )
        .redirect(format!(
            "https://{APP}/callback?code=CODE-MARK-7a2b&state=STATE-MARK-5f1c"
        )),
    ];
    flows.extend((0..MAX_AUTHS).map(|i| {
        get(
            IDP,
            format!("/authorize?response_type=code&client_id=other&redirect_uri={CB}&state=s{i}"),
        )
    }));
    flows.push(post_form(
        IDP,
        "/token",
        "grant_type=authorization_code&code=CODE-MARK-7a2b&client_id=spa\
         &code_verifier=VERIFIER-MARK-9d3e",
    ));
    let ids = plant(&w, flows);
    let rules = rules_for(&w);
    run_all(&w, &rules, *ids.last().expect("planted"));
    let capacity = rules.capacity();
    assert_eq!(
        capacity,
        Capacity {
            authorizations_dropped: 1,
            locations_dropped: 0,
        }
    );
    assert!(capacity.incomplete());
    let message = capacity.message().expect("a message");
    assert!(
        message.starts_with(
            "1 OAuth authorization was dropped from memory before its flows ended; \
             OAuth leads may be missed"
        ),
        "{message}"
    );
    // The lost lead the owner accepts: no PKCE lead for the plain request.
    assert_eq!(
        rule_points(&oauth_leads(&w))
            .into_iter()
            .filter(|(r, _)| r == PKCE_RULE)
            .count(),
        0
    );
}

/// A run that dropped nothing is not incomplete, and says nothing.
#[test]
fn a_run_that_drops_nothing_is_complete() {
    let w = world();
    let ids = plant(&w, code_flow(true, None, ""));
    let rules = rules_for(&w);
    run_all(&w, &rules, *ids.last().expect("planted"));
    assert_eq!(rules.capacity(), Capacity::default());
    assert!(!rules.capacity().incomplete());
    assert_eq!(rules.capacity().message(), None);
}

// ---- Flows in progress (bn-3k31k) ------------------------------------------------------

/// Runs `sql` on the store.
fn change(w: &World, sql: String) {
    w.read(move |conn| conn.execute_batch(&sql).expect("sql"));
}

/// th-26p88r: an HTTP/2 exchange whose response head comes before the request
/// has sent any of its body is read when the request has ended.
#[test]
fn an_exchange_still_being_sent_is_read_once_its_request_has_ended() {
    let w = world();
    let ids = plant(&w, code_flow(true, None, ""));
    let exchange = ids.last().expect("the exchange");
    change(
        &w,
        format!(
            "CREATE TEMP TABLE kept AS SELECT body_hash, body_captured, body_observed, \
             body_completeness, body_delivery FROM messages \
             WHERE flow_id = {exchange} AND kind = 'request'; \
             UPDATE messages SET body_hash = NULL, body_captured = NULL, body_observed = NULL, \
             body_completeness = NULL, body_delivery = NULL \
             WHERE flow_id = {exchange} AND kind = 'request'; \
             UPDATE flows SET state = 'live', req_size = NULL, http_version = 'HTTP/2' \
             WHERE id = {exchange};"
        ),
    );
    let rules = rules_for(&w);
    let out = rules.run(&w.leads, scope()).expect("run");
    assert_eq!((out.exchanges, out.raised), (0, 0), "{out:?}");
    change(
        &w,
        format!(
            "UPDATE messages SET (body_hash, body_captured, body_observed, body_completeness, \
             body_delivery) = (SELECT * FROM kept) WHERE flow_id = {exchange} AND kind = 'request'; \
             UPDATE flows SET req_size = (SELECT body_observed FROM kept) WHERE id = {exchange};"
        ),
    );
    let out = rules.run(&w.leads, scope()).expect("run");
    assert_eq!((out.exchanges, out.raised), (1, 1), "{out:?}");
    assert_eq!(
        keys(&oauth_leads(&w)),
        BTreeSet::from([key(PKCE_RULE, "POST", "/token", "body:code_verifier")])
    );
}

/// th-223nbq: flows out of scope take no place among those the rules come back
/// to, however many there are.
#[test]
fn flows_out_of_scope_do_not_displace_one_in_scope_that_has_not_ended() {
    let w = world();
    let q = format!("response_type=code&client_id=spa&redirect_uri={CB}&code_challenge=x");
    let ids = plant(&w, vec![get(IDP, format!("/authorize?{q}"))]);
    let held = ids[0];
    change(
        &w,
        format!("UPDATE flows SET state = 'intercepted', status = NULL WHERE id = {held};"),
    );
    let last = flood_out_of_scope(&w, held);
    let rules = rules_for(&w);
    while rules.settled() < last {
        let out = rules.run(&w.leads, scope()).expect("run");
        assert!(out.walked > 0, "{out:?}");
    }
    assert_eq!(oauth_leads(&w).len(), 0);
    change(
        &w,
        format!("UPDATE flows SET state = 'complete', status = 200 WHERE id = {held};"),
    );
    for _ in 0..TURNS {
        rules.run(&w.leads, scope()).expect("run");
    }
    assert_eq!(
        keys(&oauth_leads(&w)),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/authorize", "query:state")])
    );
}

/// th-223nbq, round 2: the scope at a flow's end decides. The host is out of
/// scope while the request is on its way, and still when the response head is
/// in.
#[test]
fn a_flow_whose_host_leaves_the_scope_and_comes_back_is_read_at_its_end() {
    let elsewhere = || {
        Arc::new(
            Scope::from_entries(vec![ScopeEntry::parse("other.example").expect("entry")])
                .expect("scope"),
        )
    };
    let w = world();
    let q = format!("response_type=code&client_id=spa&redirect_uri={CB}&code_challenge=x");
    let ids = plant(&w, vec![get(IDP, format!("/authorize?{q}"))]);
    let id = ids[0];
    let rules = rules_for(&w);
    for sql in [
        format!(
            "UPDATE flows SET state = 'live', status = NULL WHERE id = {id}; \
             INSERT INTO messages (flow_id, kind, method, target, version, headers, raw_head, \
             started_at) SELECT flow_id, 'request_sent', method, target, version, headers, X'', 1 \
             FROM messages WHERE flow_id = {id} AND kind = 'request';"
        ),
        format!(
            "UPDATE flows SET status = 200 WHERE id = {id}; \
             UPDATE messages SET body_done_at = 7 WHERE flow_id = {id} AND kind = 'request';"
        ),
    ] {
        change(&w, sql);
        for _ in 0..2 {
            rules.run(&w.leads, elsewhere()).expect("run");
        }
    }
    change(
        &w,
        format!("UPDATE flows SET state = 'complete' WHERE id = {id};"),
    );
    rules.run(&w.leads, scope()).expect("run");
    assert_eq!(
        keys(&oauth_leads(&w)),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/authorize", "query:state")])
    );
}

/// bn-3k31k: a flow held out of scope may be sent into it. In between it is
/// sent on and has no response yet.
#[test]
fn a_held_flow_out_of_scope_is_read_when_it_was_moved_into_scope() {
    let w = world();
    let q = format!("response_type=code&client_id=spa&redirect_uri={CB}&code_challenge=x");
    let ids = plant(&w, vec![get(IDP, format!("/authorize?{q}"))]);
    let held = ids[0];
    let rules = rules_for(&w);
    for (set, message) in [
        (
            "state = 'intercepted', status = NULL, host = 'other.example'",
            "DELETE FROM messages WHERE flow_id = {id} AND kind = 'response';",
        ),
        (
            "state = 'live', host = 'idp.example'",
            "INSERT INTO messages (flow_id, kind, method, target, version, headers, raw_head, \
             started_at) SELECT flow_id, 'request_sent', method, target, version, headers, X'', 1 \
             FROM messages WHERE flow_id = {id} AND kind = 'request';",
        ),
        ("state = 'complete', status = 200", ""),
    ] {
        assert!(oauth_leads(&w).iter().all(|_| false), "{set}: too early");
        let message = message.replace("{id}", &held.to_string());
        change(
            &w,
            format!("UPDATE flows SET {set} WHERE id = {held}; {message}"),
        );
        for _ in 0..2 {
            rules.run(&w.leads, scope()).expect("run");
        }
    }
    assert_eq!(
        keys(&oauth_leads(&w)),
        BTreeSet::from([key(NO_STATE_RULE, "GET", "/authorize", "query:state")])
    );
}
