//! Pages that name a user: the caller's own profile, and a leaky one that
//! shows any user's (bn-28z2).
//!
//! Owner: bn-28z2 (`authz compare`: a page that differs between users only
//! in each one's own identity is `own-data`; one user's identity in
//! another's answer is still flagged).
//!
//! Both pages are mostly fixed text, so the only difference between two
//! users' answers is a name and an e-mail address (as Juice Shop's
//! `/profile`: similarity 0.99). A user's e-mail is [`email`].
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/me/profile` | the caller's own profile: name and e-mail; logged out `401` |
//! | `GET /app/people/{name}` | LEAKY: user `name`'s profile to any logged-in user, under "Signed in as <caller>"; `?feed=1` adds the caller's own order feed ([`feed`]); unknown `404`; logged out `401` |
//! | `GET /app/me/directory` | LEAKY past the cut: the caller's own e-mail, fixed text past [`DIRECTORY_PAD`] bytes, then every user's card; `?enc=gzip` gzip-codes it; logged out `401` |
//! | `GET /app/me/identity` | JSON: the caller's `user` and `email`; logged out `401` |
//! | `GET /app/me/badge` | POISONS: sets the cookie `badge`, a JWT whose `sub` is [`VICTIM`] ([`BADGE`]); logged out `401` |
//! | `GET /app/me/note` | LEAKY: JSON note of the user the `badge` cookie names (trusted unverified), else of the caller; logged out `401` |
//! | `GET /app/me/wallet` | LEAKY: JSON `viewer` (the caller) around one account's balance and recovery hint ([`WALLET_ACCOUNT`]), the same for every user; logged out `401` |
//! | `GET /app/me/statement` | LEAKY: "Signed in as <caller>" around one account's statement ([`STATEMENT`]), the same for every user; logged out `401` |
//! | `GET /app/me/orders` | the caller's own order feed ([`feed`]) under "Signed in as <caller>": per-user data; logged out `401` |
//! | `GET /app/me/account` | JSON: the caller's own account ([`account`]): `data.owner` names the caller, `data.orders` are the caller's own, beside a large shared catalog; logged out `401` |
//! | `GET /app/me/vault` | LEAKY to the logged out: JSON, [`account`]'s shape under a tenant keyed by [`KEY_MARK`], with an owner field keyed by it ([`vault`]); logged out, alice's vault |
//! | `GET /app/me/ledger` | LEAKY: JSON, one account's ledger ([`ledger`]) for every user, only `data.owner` names the caller; its two epoch fields never change, and the `Date` header is near them for alice only; logged out `401` |
//! | `GET /app/passes/{name}` | ROTATES and LEAKS: user `name`'s newest pass ([`pass`]) to any logged-in user, as JSON; the caller's own first gets a new pass (`Set-Cookie: pass=`, a JWT whose `sub` is it); unknown `404`; logged out `401` |
//! | `GET /app/passes/{name}/first` | LEAKY: user `name`'s first pass, never a new one; unknown `404`; logged out `401` |
//!
//! `wallet` and `statement` differ between users only in who asks, so
//! masking the identities makes them `own-data`, although the rest is one
//! account's data shown to everyone (review cr-uxh733 of bn-28z2: masking
//! explains a cell, it never clears one).
//!
//! `directory` puts the leak after the first MiB `authz compare` reads of an
//! answer (lead review of bn-28z2): what it reads differs only in the
//! caller's own e-mail, and the rest shows the other users'. The e-mail is
//! longer than the compare's identity sentinel, so masking shortens what is
//! read.
//!
//! `passes/{name}` is a session that changes during a comparison (review
//! cr-2htawl of bn-28z2): every read of one's own board issues a new pass
//! in a token cookie, so the identity a comparison knows for a session
//! must follow its jar; another user's read shows the newest pass, and
//! `first` the oldest. The counts are per process ([`super::state`]).
//!
//! `account` is own data with structured owner evidence (bn-2xgm): the
//! owner object follows the caller's identity and the caller's own orders
//! differ from user to user, while the shared catalog keeps two users'
//! answers above the `same` threshold. `wallet` (a `viewer` envelope) and
//! `statement` (an HTML banner) have no such evidence.
//!
//! `vault` is own data with owner evidence whose path holds keys that are
//! the target's text (review th-2zgsq7 of bn-2xgm): the evidence must show
//! them as `[key]`, never [`KEY_MARK`]. Logged out it answers alice's
//! vault, so a scan has a finding whose detail carries bob's evidence.
//!
//! `ledger` is the leak a `Date` header must not hide (review th-1hmzma of
//! bn-2xgm): the numbers `opened` and `closed` are the same for everyone,
//! but alice's `Date` is near them (so they read as times) and everyone
//! else's is 1970 (so they read as numbers). Only raw values that differ
//! are a change: no owner evidence, and the `own-data` finding stays.
//!
//! `people/{name}?feed=1` is the leak with enough other changes (review
//! cr-uxh733 of bn-28z2): another user's card and the caller's own order
//! feed, which differs from user to user in every line, so the answers are
//! `different` and the leak must still be flagged.

use std::fmt::Write as _;
use std::io;
use std::io::Write as _;

use super::auth::{Out, current_user, esc};
use super::router::{AppRoute, Call};
use super::state::State;
use crate::server::{Conn, Next, Request, Stream};

/// The victim a poisoned badge names (review cr-uxh733 of bn-28z2).
pub const VICTIM: &str = "victim-90001";

/// The `badge` cookie that `badge` sets: a JWT naming [`VICTIM`].
///
/// `HS256`, signature `sig`, never checked; the payload is
/// `{"sub":"victim-90001"}`. A session that learns it carries a token
/// naming the victim, which `authz compare` must not take as the session's
/// own identity.
pub const BADGE: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2aWN0aW0tOTAwMDEifQ.c2ln";

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/me/profile",
        "own_profile",
        "the caller's own profile (name, e-mail)",
    ),
    AppRoute::new(
        "GET",
        "/app/people/{name}",
        "person",
        "LEAKY: any user's profile to any logged-in user",
    ),
    AppRoute::new(
        "GET",
        "/app/me/directory",
        "directory",
        "LEAKY past the first MiB: own e-mail, padding, then every user's card (?enc=gzip)",
    ),
    AppRoute::new(
        "GET",
        "/app/me/identity",
        "identity",
        "JSON: the caller's user name and e-mail",
    ),
    AppRoute::new(
        "GET",
        "/app/me/badge",
        "badge",
        "POISONS: sets a JWT cookie naming the victim",
    ),
    AppRoute::new(
        "GET",
        "/app/me/note",
        "note",
        "LEAKY: the note of whoever the badge cookie names, else the caller's",
    ),
    AppRoute::new(
        "GET",
        "/app/me/wallet",
        "wallet",
        "LEAKY: the caller as viewer around one account's balance, for every user",
    ),
    AppRoute::new(
        "GET",
        "/app/me/statement",
        "statement",
        "LEAKY: Signed in as the caller around one account's statement, for every user",
    ),
    AppRoute::new(
        "GET",
        "/app/me/orders",
        "orders",
        "the caller's own order feed",
    ),
    AppRoute::new(
        "GET",
        "/app/me/account",
        "account",
        "JSON: the caller's own account (owner, orders) beside a shared catalog",
    ),
    AppRoute::new(
        "GET",
        "/app/me/vault",
        "vault",
        "LEAKY to the logged out: the caller's own account under keys that are the target's text",
    ),
    AppRoute::new(
        "GET",
        "/app/me/ledger",
        "ledger",
        "LEAKY: one account's ledger for every user, the Date near its epoch fields for alice only",
    ),
    AppRoute::new(
        "GET",
        "/app/passes/{name}",
        "passes",
        "ROTATES and LEAKS: a user's newest pass; the caller's own gets a new pass cookie first",
    ),
    AppRoute::new(
        "GET",
        "/app/passes/{name}/first",
        "first_pass",
        "LEAKY: a user's first pass",
    ),
];

/// The pass counter of `user` (a fixed name: counters are `&'static`).
fn pass_counter(user: &str) -> Option<&'static str> {
    match user {
        "admin" => Some("pass-admin"),
        "alice" => Some("pass-alice"),
        "bob" => Some("pass-bob"),
        _ => None,
    }
}

/// Take every user's pass counter back to 0.
///
/// `POST /app/_reset` does it too, with the sessions. The counters are
/// process-wide and a test that reads the boards leaves them where it ended,
/// so a process that runs several such tests calls this before each.
pub fn reset_passes() {
    super::state::with(|s| {
        for name in ["pass-admin", "pass-alice", "pass-bob"] {
            s.clear_counter(name);
        }
    });
}

/// `user`'s pass number `n`: `tkt-<code>-<n, 4 digits>`, the code fixed
/// per user and unlike any name, so a pass never holds the user's name.
#[must_use]
pub fn pass(user: &str, n: u64) -> String {
    let code = match user {
        "admin" => "k7",
        "alice" => "q3",
        "bob" => "z9",
        _ => "x0",
    };
    format!("tkt-{code}-{n:04}")
}

/// The `pass` cookie value for pass `sub`: a JWT (`HS256`, the testbed's
/// public key) whose `sub` is it.
#[must_use]
pub fn pass_token(sub: &str) -> String {
    super::passive::jwt("HS256", &serde_json::json!({ "sub": sub }))
}

/// The board of `user` as `caller` reads it: the caller's own issues a new
/// pass first (`passes`); `first` shows the first pass, never a new one.
fn pass_board(caller: &str, user: &str, first: bool) -> Option<Out> {
    let counter = pass_counter(user)?;
    if first {
        let shown = (super::state::counter(counter) > 0).then(|| pass(user, 1));
        return Some(Out::json(
            200,
            &serde_json::json!({ "board": "passes", "pass": shown }),
        ));
    }
    if caller == user {
        let sub = pass(user, super::state::bump(counter));
        let token = pass_token(&sub);
        return Some(
            Out::json(200, &serde_json::json!({ "board": "passes", "pass": sub }))
                .with_header("Set-Cookie", format!("pass={token}; Path=/; HttpOnly")),
        );
    }
    let n = super::state::counter(counter);
    let shown = (n > 0).then(|| pass(user, n));
    Some(Out::json(
        200,
        &serde_json::json!({ "board": "passes", "pass": shown }),
    ))
}

/// The one account `wallet` shows every user (beside `viewer`).
pub const WALLET_ACCOUNT: &str = "4111-0001";

/// The recovery hint of [`WALLET_ACCOUNT`], in `wallet` for every user.
pub const WALLET_HINT: &str = "first pet Biscuit";

/// The one account statement `statement` shows every user.
pub const STATEMENT: &str =
    "<p>Account 4111-0001: balance 1000.00; recovery hint: first pet Biscuit</p>";

/// Bytes of fixed text between the caller's card and every user's in
/// `directory`: past `authz compare`'s 1 MiB read.
pub const DIRECTORY_PAD: usize = 1_100_000;

/// The directory page as `caller` sees it.
#[must_use]
pub fn directory(caller: &str) -> String {
    let mut pad = String::with_capacity(DIRECTORY_PAD + ABOUT.len());
    while pad.len() < DIRECTORY_PAD {
        pad.push_str(ABOUT);
        pad.push('\n');
    }
    let everyone: String = super::state::USERS.iter().map(|u| card(u.name)).collect();
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>Directory - testbed app</title>\n</head>\n<body>\n<h1>Directory</h1>\n<p>Your address: {}</p>\n<pre>{pad}</pre>\n{everyone}\n</body></html>\n",
        esc(&email(caller))
    )
}

/// Lines in [`feed`].
pub const FEED_LINES: u32 = 40;

/// The caller's own order feed: [`FEED_LINES`] lines whose numbers and items
/// follow from the caller's name, so two users' feeds share almost no token.
#[must_use]
pub fn feed(caller: &str) -> String {
    const ITEMS: [&str; 7] = [
        "kettle", "teacup", "saucer", "strainer", "cosy", "caddy", "infuser",
    ];
    let seed: u32 = caller.bytes().map(u32::from).sum();
    let mut out = String::from("<h2>Your orders</h2>\n<ul class=\"feed\">\n");
    for n in 0..FEED_LINES {
        let id = seed * 1000 + n * 37;
        let item = ITEMS[((seed + n) % 7) as usize];
        let _ = writeln!(
            out,
            "<li>order {id}: {item} x{} for {}.{:02}</li>",
            (seed + n) % 9 + 1,
            seed + n * 3,
            (seed * n) % 100
        );
    }
    out.push_str("</ul>");
    out
}

/// Items in the shared catalog of [`account`].
pub const CATALOG_ITEMS: u32 = 60;

/// The caller's own account as JSON.
///
/// `data.owner` (name and e-mail), `data.orders` (two orders whose ids and
/// totals follow from the caller's name), and a catalog of
/// [`CATALOG_ITEMS`] items that is the same for every user.
#[must_use]
pub fn account(caller: &str) -> serde_json::Value {
    let seed: u32 = caller.bytes().map(u32::from).sum();
    let orders: Vec<serde_json::Value> = (0..2)
        .map(|n| serde_json::json!({ "id": format!("o-{}", seed * 10 + n), "total_cents": seed * 7 + n * 13 }))
        .collect();
    let catalog: Vec<serde_json::Value> = (0..CATALOG_ITEMS)
        .map(|i| {
            serde_json::json!({
                "sku": format!("tea-{i}"),
                "name": format!("Teapot model {i}"),
                "price_cents": 1000 + i * 25,
            })
        })
        .collect();
    serde_json::json!({
        "data": {
            "owner": { "name": caller, "email": email(caller) },
            "plan": "standard",
            "orders": orders,
        },
        "catalog": catalog,
    })
}

/// The text of the keys [`vault`] holds (a tenant key and an owner field
/// key): never shown by owner evidence.
pub const KEY_MARK: &str = "tenant-7f3a@vault.test";

/// An all-letter key [`vault`] holds (review th-28o1wf of bn-2xgm: a key
/// of letters is the target's text too): never shown by owner evidence.
pub const ALPHA_MARK: &str = "qvaultsecrettokenz";

/// [`account`] of `caller` with its `data` under
/// `tenants.<KEY_MARK>.<ALPHA_MARK>`, and owner fields keyed
/// `<KEY_MARK>.ref` and `<ALPHA_MARK>` that hold the caller's e-mail.
#[must_use]
pub fn vault(caller: &str) -> serde_json::Value {
    let mut page = account(caller);
    let mut data = page["data"].take();
    data["owner"][format!("{KEY_MARK}.ref")] = serde_json::Value::String(email(caller));
    data["owner"][ALPHA_MARK] = serde_json::Value::String(email(caller));
    page["data"] = serde_json::json!({ "tenants": { KEY_MARK: { ALPHA_MARK: data } } });
    page
}

/// The `Date` [`ledger`] sends alice: near its epoch fields.
pub const LEDGER_DATE: &str = "Sat, 21 Nov 2026 10:00:00 GMT";

/// One account's ledger, the same for every user but `data.owner` (the
/// caller): two epoch fields near [`LEDGER_DATE`], the balance, and the
/// shared catalog of [`account`].
#[must_use]
pub fn ledger(caller: &str) -> serde_json::Value {
    let mut page = account(caller);
    page["data"] = serde_json::json!({
        "owner": { "name": caller, "email": email(caller) },
        "opened": 1_795_255_100_u64,
        "closed": 1_795_255_300_u64,
        "balance_cents": 100_000,
        "account": "victim ledger",
    });
    page
}

/// The e-mail address of `user`.
#[must_use]
pub fn email(user: &str) -> String {
    format!("{user}@app.testbed.test")
}

/// The fixed text both pages carry.
const ABOUT: &str = "This page lists what the shop keeps about an account: the name it signs in with and the address \
     the shop writes to about orders, invoices and deliveries. Nothing else is kept here. Orders are under the \
     account page, invoices under each order, and messages in the inbox. To change the name shown to other \
     customers, edit the profile; to close the account, write to the shop from the address below.";

fn card(user: &str) -> String {
    format!(
        "<dl class=\"card\">\n<dt>Name</dt><dd>{}</dd>\n<dt>E-mail</dt><dd>{}</dd>\n</dl>",
        esc(user),
        esc(&email(user))
    )
}

/// The caller's own profile page.
#[must_use]
pub fn own_profile(caller: &str) -> String {
    page(caller, "Your profile", &card(caller))
}

/// The page of `user`'s profile as `caller` sees it.
#[must_use]
pub fn person(caller: &str, user: &str) -> String {
    page(caller, "Profile", &card(user))
}

fn page(caller: &str, title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>{title} - testbed app</title>\n</head>\n<body>\n<p class=\"whoami\">Signed in as {}</p>\n<h1>{title}</h1>\n<p>{ABOUT}</p>\n{body}\n</body></html>\n",
        esc(caller)
    )
}

/// The answer to `req` for matched route `call`.
#[must_use]
pub fn handle(call: &Call, req: &Request) -> Out {
    let Some(caller) = current_user(call) else {
        if call.id == "vault" {
            return Out::json(200, &vault("alice"));
        }
        return Out::text(401, "text/plain; charset=utf-8", "sign in first\n");
    };
    match call.id {
        "own_profile" => Out::html(200, &own_profile(caller.name)),
        "directory" => {
            let page = directory(caller.name);
            if req.param("enc") != Some("gzip") {
                return Out::html(200, &page);
            }
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            let coded = gz.write_all(page.as_bytes()).and_then(|()| gz.finish());
            coded.map_or_else(
                |_| Out::text(500, "text/plain", "gzip failed\n"),
                |body| {
                    let mut out =
                        Out::html(200, "").with_header("Content-Encoding", "gzip".to_owned());
                    out.body = body;
                    out
                },
            )
        }
        "badge" => Out::text(200, "text/plain; charset=utf-8", "badge issued\n")
            .with_header("Set-Cookie", format!("badge={BADGE}; Path=/; HttpOnly")),
        "note" => {
            let user = if call.cookies.get("badge") == Some(BADGE) {
                VICTIM
            } else {
                caller.name
            };
            Out::json(200, &serde_json::json!({ "user": user, "note": ABOUT }))
        }
        "wallet" => Out::json(
            200,
            &serde_json::json!({
                "viewer": caller.name,
                "account": WALLET_ACCOUNT,
                "balance_cents": 100_000,
                "recovery_hint": WALLET_HINT,
            }),
        ),
        "statement" => Out::html(200, &page(caller.name, "Statement", STATEMENT)),
        "orders" => Out::html(200, &page(caller.name, "Your orders", &feed(caller.name))),
        "account" => Out::json(200, &account(caller.name)),
        "vault" => Out::json(200, &vault(caller.name)),
        "ledger" => {
            let date = if caller.name == "alice" {
                LEDGER_DATE
            } else {
                "Thu, 01 Jan 1970 00:00:00 GMT"
            };
            Out::json(200, &ledger(caller.name)).with_header("Date", date.to_owned())
        }
        "passes" | "first_pass" => call
            .params
            .get("name")
            .and_then(|name| pass_board(caller.name, name, call.id == "first_pass"))
            .unwrap_or_else(|| Out::text(404, "text/plain; charset=utf-8", "no such user\n")),
        "identity" => Out::json(
            200,
            &serde_json::json!({ "user": caller.name, "email": email(caller.name) }),
        ),
        "person" => call.params.get("name").and_then(State::user).map_or_else(
            || Out::text(404, "text/plain; charset=utf-8", "no such user\n"),
            |user| {
                let mut page = person(caller.name, user.name);
                if req.param("feed") == Some("1") {
                    page = page.replace("</body>", &format!("{}\n</body>", feed(caller.name)));
                }
                Out::html(200, &page)
            },
        ),
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let out = handle(call, req);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::*;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("identity.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }

    #[test]
    fn the_own_profile_names_the_caller_and_the_leaky_page_another_user() {
        let alice = own_profile("alice");
        assert!(alice.contains("Signed in as alice"), "{alice}");
        assert!(alice.contains("alice@app.testbed.test"), "{alice}");
        let leak = person("bob", "alice");
        assert!(leak.contains("Signed in as bob"), "{leak}");
        assert!(leak.contains("alice@app.testbed.test"), "{leak}");
        assert!(!leak.contains("bob@"), "{leak}");
        let all = directory("bob");
        let cut = all.find("alice@").expect("alice's card");
        assert!(cut > DIRECTORY_PAD, "the leak is past the pad");
        assert!(all[..cut].contains("bob@app.testbed.test"));
        assert!(!all[..cut].contains("bob<"), "only the e-mail names bob");
        // Two users' feeds share no line.
        let (a, b) = (feed("alice"), feed("bob"));
        assert!(
            a.lines()
                .filter(|l| l.starts_with("<li>"))
                .all(|l| !b.contains(l)),
            "{a}\n{b}"
        );
        assert!(!a.contains("alice") && !b.contains("bob"));
    }
}
