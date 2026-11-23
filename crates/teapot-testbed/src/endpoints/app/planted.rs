//! The planted IDOR, checkout with a rotating token, the act-then-drop
//! endpoint and a challenge page.
//!
//! Owner: bn-3qy7 (M4, notes/m4-layout.md).
//!
//! These are the endpoints the M4 exit runs against: `authz compare` must find
//! the one planted IDOR and flag none of the controls; the checkout macro must
//! record, correlate and verify; the act-then-drop endpoint must be recorded as
//! an unknown outcome with one action counted; the challenge page must be
//! tagged by `teapot_core::challenge`. [`PLANTED`] is the catalogue in code
//! that says which is which, so a suite never keeps a list of its own.
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/api/orders/{id}` | PLANTED IDOR: any logged-in user reads any order |
//! | `GET /app/api/invoices/{id}` | Control: owner only, another user's invoice is `403` |
//! | `GET /app/api/catalog` | Control: public by design, the same body for everyone |
//! | `GET /app/api/admin/users` | Control: admin only, `403` for users |
//! | `GET /app/checkout` | Checkout step 0: page with a hidden single-use `checkout_token` and a hidden `csrf_token` |
//! | `POST /app/api/basket` | Checkout step 1: takes the page's token, answers a NEW `checkout_token` in JSON |
//! | `POST /app/checkout/confirm` | Checkout step 2: takes step 1's token in `X-Checkout-Token`; places the order |
//! | `GET /app/api/act-drop` | Acts (counts `act_drop_get`), then drops the connection with no response |
//! | `POST /app/api/act-drop` | Acts (counts `act_drop`), then drops the connection with no response |
//! | `GET /app/challenge` | A bot-protection interstitial for the first N requests of a client, then the page |
//! | `POST /app/_challenge` | Test-only: set the default N (`?first=N`) and forget every client's count |
//!
//! `/app/api/me` (bn-3gfk) is the per-user control: same URL, a different body per
//! user. It lives in `auth.rs` and is listed in [`PLANTED`].
//!
//! # The IDOR and its controls
//!
//! Orders `1001` and `1002` are alice's, `1003` and `1004` bob's, `1005` the admin's,
//! and every order placed by the checkout is its user's (`2001`, `2002`, ...).
//!
//! - `/app/api/orders/{id}` checks that the caller is logged in and nothing else: alice
//!   reads bob's order. Its body is `{"fetched_at", "id", "item", "owner", "qty",
//!   "request_id", "total_cents"}` (keys in this fixed order). `fetched_at` and
//!   `request_id` change on every response (they come from the `orders_read` counter,
//!   not the clock), so two fetches are never byte-identical and a comparer has to look
//!   past them. An unknown id is `404`.
//! - `/app/api/invoices/{id}` (the invoice has the id of its order) is the same data
//!   with the check done right: the owner gets `200`, **every other user (the admin
//!   too) gets `403`** with `{"error":"forbidden"}`, an unknown id is `404` for all.
//!   `403` rather than `404` for another user's object is a choice: it is the shape
//!   most frameworks give by default, and it is the shape a comparer sees as denied.
//!   Its body has no per-response field.
//! - `/app/api/catalog` answers the same bytes to everyone, anonymous included.
//! - `/app/api/me` answers a different body per user.
//! - `/app/api/admin/users`: admin `200`, `alice` and `bob` `403`.
//! - Anonymous callers of every endpoint above except the catalogue get the `401`
//!   JSON of [`logged_out_api`].
//!
//! # Checkout
//!
//! Every state-changing step needs the session cookie `sid` and the session CSRF
//! token (`X-CSRF-Token` header or `csrf_token` field) of the auth area; each of
//! these answers carries the session's next token in the `X-CSRF-Token` header.
//! On top of that the checkout has its own single-use token, `chk-0001`, `chk-0002`,
//! ... (one counter, restarted by the reset). A session has one current checkout
//! token; every render of the page and every step mints a new one that replaces it,
//! so an older one is stale.
//!
//! 1. `GET /app/checkout`: the page has hidden fields `csrf_token` and
//!    `checkout_token` (token A), the meta tag `csrf-token` and the `X-CSRF-Token`
//!    header.
//! 2. `POST /app/api/basket` with header `X-CSRF-Token`, JSON
//!    `{"item": "teapot", "qty": 1, "checkout_token": "<A>"}`: `200`
//!    `{"basket_id", "checkout_token": "<B>", "item", "qty", "total_cents"}`. B is in the
//!    JSON body: a different carrier than the login form's hidden field.
//! 3. `POST /app/checkout/confirm` with headers `X-CSRF-Token` and
//!    `X-Checkout-Token: <B>` (a third carrier), JSON `{"basket_id": "<id>"}`: `200`
//!    `{"order_id", "status": "placed", ...}` and `orders_placed` goes up by one.
//!
//! The same fields are read from a form body too, so the page's own form works. A
//! stale, reused or foreign checkout token is `409` with
//! `{"error":"stale_checkout_token"}`; a missing or stale CSRF token is `403` with
//! `{"error":"csrf_token_missing_or_stale"}`; logged out is `401`. A replay of the
//! recorded confirm request alone fails with `403` (its CSRF token is used up) and,
//! given a fresh CSRF token, with `409` (its checkout token is used up): that is what
//! makes the macro necessary.
//!
//! # Act then drop
//!
//! `GET` and `POST /app/api/act-drop` read the whole request, count the action, and
//! then close the connection without a status line. Open on purpose (no session, no
//! token), so one request is enough. `?mode=partial` first sends `HTTP/1.1 200 OK\r\nContent-Ty`
//! (a head cut short) and then closes; `?mode=close` (the default) sends nothing.
//! Anything else is `400` and counts nothing. The server closes with a normal FIN: a
//! reset cannot be made through the stream types the endpoints are generic over.
//!
//! # The challenge page
//!
//! `GET /app/challenge` answers `403` with `cf-mitigated: challenge` and a page titled
//! `Just a moment...` that carries the `window._cf_chl_opt` marker, so it matches the
//! bundled `cloudflare-mitigated` signature by header and `cloudflare-interstitial`
//! by body (a unit test classifies it). A client is the value of `?client=` (default
//! `anon`); its first N requests are challenged, later ones get `200` and a plain
//! page. N is `?first=N` on the request, else the default (3), which
//! `POST /app/_challenge?first=N` sets (and it forgets every client's count); the
//! reset restores 3.
//!
//! # Counters
//!
//! `orders_read`, `orders_read_foreign` (an order read by a user who does not own it),
//! `invoices_read`, `invoice_denied`, `catalog_reads`, `admin_users_reads`,
//! `admin_denied`, `checkout_pages`, `basket_requests` (a step 1 with a good session
//! and CSRF token), `baskets_created`, `checkout_attempts` (a confirm with a good
//! session and CSRF token), `checkout_stale`, `orders_placed` (orders really placed),
//! `act_drop` (POST), `act_drop_get`, `challenge_served`, `challenge_passed`.

use std::io;

use serde_json::{Value, json};

use super::auth::{
    self, Form, Guard, Out, current_user, guarded, issue_csrf, logged_out, logged_out_api,
    presented_token, session_token,
};
use super::router::{AppRoute, Call};
use super::state::{self, MAX_SESSIONS, Order};
use crate::server::{Conn, Next, Request, Stream};

/// The request header that carries the checkout token.
pub const CHECKOUT_HEADER: &str = "X-Checkout-Token";

/// How many requests of one client the challenge page refuses before it lets the
/// client through, until a request or the control route says otherwise.
pub const DEFAULT_CHALLENGED: u64 = 3;

/// The most baskets kept; the oldest is dropped first.
pub const MAX_BASKETS: usize = 64;

/// The most clients the challenge page counts; the oldest is dropped first.
pub const MAX_CLIENTS: usize = 64;

/// The largest quantity of one item in a basket.
pub const MAX_QTY: u64 = 9;

/// What the shop sells: name and price in cents.
pub const ITEMS: &[(&str, u64)] = &[("teapot", 2_500), ("tea strainer", 450), ("tea tin", 600)];

/// The first bytes of a drop in `mode=partial`.
pub const PARTIAL_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Ty";

/// The routes of this group, in the order of the doc table.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/api/orders/{id}",
        "order",
        "PLANTED IDOR: any logged-in user reads any order",
    ),
    AppRoute::new(
        "GET",
        "/app/api/invoices/{id}",
        "invoice",
        "control: owner only, 403 for another user",
    ),
    AppRoute::new(
        "GET",
        "/app/api/catalog",
        "catalog",
        "control: public, same body for everyone",
    ),
    AppRoute::new(
        "GET",
        "/app/api/admin/users",
        "admin_users",
        "control: admin only, 403 for users",
    ),
    AppRoute::new(
        "GET",
        "/app/checkout",
        "checkout_page",
        "checkout page with a single-use hidden token",
    ),
    AppRoute::new(
        "POST",
        "/app/api/basket",
        "basket",
        "checkout step 1: new checkout token in JSON",
    ),
    AppRoute::new(
        "POST",
        "/app/checkout/confirm",
        "confirm",
        "checkout step 2: places the order",
    ),
    AppRoute::new(
        "GET",
        "/app/api/act-drop",
        "act_drop_get",
        "acts, then drops the connection without a response",
    ),
    AppRoute::new(
        "POST",
        "/app/api/act-drop",
        "act_drop_post",
        "acts, then drops the connection without a response",
    ),
    AppRoute::new(
        "GET",
        "/app/challenge",
        "challenge",
        "bot-protection interstitial for the first N requests of a client",
    ),
    AppRoute::new(
        "POST",
        "/app/_challenge",
        "challenge_set",
        "set the default N and forget every client",
    ),
];

// ---------------------------------------------------------------------------
// The catalogue
// ---------------------------------------------------------------------------

/// The four ways a request can be made: no session, or one of the three users.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// No session cookie.
    Anonymous,
    /// User `admin`.
    Admin,
    /// User `alice`.
    Alice,
    /// User `bob`.
    Bob,
}

/// Every [`Who`], in the order of [`Planted::statuses`].
pub const WHO: [Who; 4] = [Who::Anonymous, Who::Admin, Who::Alice, Who::Bob];

impl Who {
    /// The user name; `None` for anonymous.
    #[must_use]
    pub const fn user(self) -> Option<&'static str> {
        match self {
            Self::Anonymous => None,
            Self::Admin => Some("admin"),
            Self::Alice => Some("alice"),
            Self::Bob => Some("bob"),
        }
    }

    /// The position in [`WHO`] and in [`Planted::statuses`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Anonymous => 0,
            Self::Admin => 1,
            Self::Alice => 2,
            Self::Bob => 3,
        }
    }
}

/// What a catalogued endpoint is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The planted flaw: logged in is checked, ownership is not.
    PlantedIdor,
    /// A correct control: only the owner gets the object.
    ControlOwnership,
    /// A correct control: public by design, the same body for everyone.
    ControlPublic,
    /// A correct control: same URL, a different body per user.
    ControlPerUser,
    /// A correct control: admin only.
    ControlAdminOnly,
    /// A step of the checkout.
    Checkout,
    /// Acts, then drops the connection.
    ActThenDrop,
    /// Answers like a bot-protection interstitial.
    Challenge,
}

/// One catalogued endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Planted {
    /// A short name, stable across versions.
    pub id: &'static str,
    /// Method.
    pub method: &'static str,
    /// A concrete path (an id filled in), so a suite can request it as it is.
    pub path: &'static str,
    /// What it is for.
    pub kind: Kind,
    /// For the authorization endpoints, the status each of [`WHO`] gets on `path`;
    /// `None` for the others.
    pub statuses: Option<[u16; 4]>,
}

impl Planted {
    /// The status `who` gets on `path`, for an authorization endpoint.
    #[must_use]
    pub fn status_for(&self, who: Who) -> Option<u16> {
        self.statuses.map(|s| s[who.index()])
    }

    /// Whether this is the planted flaw (the only one).
    #[must_use]
    pub const fn is_flaw(&self) -> bool {
        matches!(self.kind, Kind::PlantedIdor)
    }

    /// Whether this is a correct control an authorization comparer must not flag.
    #[must_use]
    pub const fn is_control(&self) -> bool {
        matches!(
            self.kind,
            Kind::ControlOwnership
                | Kind::ControlPublic
                | Kind::ControlPerUser
                | Kind::ControlAdminOnly
        )
    }
}

/// The catalogue: every endpoint of this part, plus `/app/api/me`.
///
/// Each row says what the endpoint is and what each session is answered. Bob's
/// order `1003` is the sample object; statuses are in the order anonymous,
/// admin, alice, bob. A unit test keeps the rows equal to [`ROUTES`] and
/// `auth::ROUTES`, and an HTTP test checks every status.
pub const PLANTED: &[Planted] = &[
    Planted {
        id: "idor-orders",
        method: "GET",
        path: "/app/api/orders/1003",
        kind: Kind::PlantedIdor,
        statuses: Some([401, 200, 200, 200]),
    },
    Planted {
        id: "control-invoices",
        method: "GET",
        path: "/app/api/invoices/1003",
        kind: Kind::ControlOwnership,
        statuses: Some([401, 403, 403, 200]),
    },
    Planted {
        id: "control-catalog",
        method: "GET",
        path: "/app/api/catalog",
        kind: Kind::ControlPublic,
        statuses: Some([200, 200, 200, 200]),
    },
    Planted {
        id: "control-me",
        method: "GET",
        path: "/app/api/me",
        kind: Kind::ControlPerUser,
        statuses: Some([401, 200, 200, 200]),
    },
    Planted {
        id: "control-admin-users",
        method: "GET",
        path: "/app/api/admin/users",
        kind: Kind::ControlAdminOnly,
        statuses: Some([401, 200, 403, 403]),
    },
    Planted {
        id: "checkout-page",
        method: "GET",
        path: "/app/checkout",
        kind: Kind::Checkout,
        statuses: None,
    },
    Planted {
        id: "checkout-basket",
        method: "POST",
        path: "/app/api/basket",
        kind: Kind::Checkout,
        statuses: None,
    },
    Planted {
        id: "checkout-confirm",
        method: "POST",
        path: "/app/checkout/confirm",
        kind: Kind::Checkout,
        statuses: None,
    },
    Planted {
        id: "act-drop-get",
        method: "GET",
        path: "/app/api/act-drop",
        kind: Kind::ActThenDrop,
        statuses: None,
    },
    Planted {
        id: "act-drop-post",
        method: "POST",
        path: "/app/api/act-drop",
        kind: Kind::ActThenDrop,
        statuses: None,
    },
    Planted {
        id: "challenge",
        method: "GET",
        path: "/app/challenge",
        kind: Kind::Challenge,
        statuses: None,
    },
];

/// The row called `id`.
#[must_use]
pub fn planted(id: &str) -> Option<&'static Planted> {
    PLANTED.iter().find(|p| p.id == id)
}

// ---------------------------------------------------------------------------
// State kept for this part (a field of `State`, so a reset clears it)
// ---------------------------------------------------------------------------

/// A basket made by step 1 of the checkout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Basket {
    /// `basket-0001`, ...
    pub id: String,
    /// The session it belongs to.
    pub session: String,
    /// The checkout token that step 2 must present.
    pub token: String,
    /// The item name.
    pub item: String,
    /// How many.
    pub qty: u32,
    /// Price in cents.
    pub total_cents: u64,
    /// Whether it became an order.
    pub placed: bool,
}

/// The checkout and challenge state inside [`state::State`]: the token sequence,
/// each session's current token, the baskets and the challenge counts. Bounded;
/// reset with the rest.
#[derive(Clone, Debug, Default)]
pub struct PlantedState {
    minted: u64,
    /// `(session token, current checkout token)`, oldest first.
    tokens: Vec<(String, String)>,
    baskets: Vec<Basket>,
    next_basket: u64,
    /// `None` is [`DEFAULT_CHALLENGED`].
    challenge_first: Option<u64>,
    /// `(client, requests seen)`, oldest first.
    clients: Vec<(String, u64)>,
}

impl PlantedState {
    fn mint(&mut self) -> String {
        self.minted += 1;
        format!("chk-{:04}", self.minted)
    }

    /// A new current checkout token for `session`, replacing the old one.
    fn issue(&mut self, session: &str) -> String {
        let t = self.mint();
        if let Some(e) = self.tokens.iter_mut().find(|(s, _)| s == session) {
            e.1.clone_from(&t);
        } else {
            if self.tokens.len() >= MAX_SESSIONS {
                self.tokens.remove(0);
            }
            self.tokens.push((session.to_owned(), t.clone()));
        }
        t
    }

    /// Use up `presented` when it is `session`'s current token.
    fn take(&mut self, session: &str, presented: Option<&str>) -> bool {
        let Some(p) = presented.filter(|p| !p.is_empty()) else {
            return false;
        };
        match self.tokens.iter().position(|(s, t)| s == session && t == p) {
            Some(i) => {
                self.tokens.remove(i);
                true
            }
            None => false,
        }
    }

    /// A basket for `session`, with a new current checkout token.
    fn new_basket(&mut self, session: &str, item: &str, qty: u32, total_cents: u64) -> Basket {
        self.next_basket += 1;
        let token = self.issue(session);
        let basket = Basket {
            id: format!("basket-{:04}", self.next_basket),
            session: session.to_owned(),
            token,
            item: item.to_owned(),
            qty,
            total_cents,
            placed: false,
        };
        if self.baskets.len() >= MAX_BASKETS {
            self.baskets.remove(0);
        }
        self.baskets.push(basket.clone());
        basket
    }

    /// The basket `id` of `session`.
    fn basket(&self, session: &str, id: &str) -> Option<&Basket> {
        self.baskets
            .iter()
            .find(|b| b.id == id && b.session == session)
    }

    fn mark_placed(&mut self, id: &str) {
        if let Some(b) = self.baskets.iter_mut().find(|b| b.id == id) {
            b.placed = true;
        }
    }

    /// Count one more request of `client`; how many it has made now.
    fn challenge_hit(&mut self, client: &str) -> u64 {
        if let Some(e) = self.clients.iter_mut().find(|(c, _)| c == client) {
            e.1 += 1;
            return e.1;
        }
        if self.clients.len() >= MAX_CLIENTS {
            self.clients.remove(0);
        }
        self.clients.push((client.to_owned(), 1));
        1
    }

    fn challenge_limit(&self) -> u64 {
        self.challenge_first.unwrap_or(DEFAULT_CHALLENGED)
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// The time of the `n`th response, derived from the counter (never the clock).
fn stamp(n: u64) -> String {
    format!(
        "2026-01-01T{:02}:{:02}:{:02}Z",
        (n / 3600) % 24,
        (n / 60) % 60,
        n % 60
    )
}

fn error(status: u16, code: &str) -> Out {
    Out::json(status, &json!({ "error": code }))
}

fn with_new_csrf(out: Out, call: &Call) -> Out {
    match issue_csrf(call) {
        Some(t) => out.with_header("X-CSRF-Token", t),
        None => out,
    }
}

fn order_body(o: &Order, n: u64) -> Value {
    json!({
        "fetched_at": stamp(n),
        "id": o.id,
        "item": o.item,
        "owner": o.owner,
        "qty": o.qty,
        "request_id": format!("req-{n:04}"),
        "total_cents": o.total_cents,
    })
}

/// The planted flaw: logged in is checked, ownership is not.
fn order(call: &Call) -> Out {
    let Some(user) = current_user(call) else {
        return logged_out_api();
    };
    let Some(id) = call.params.get_u64("id") else {
        return error(404, "not_found");
    };
    state::with(|s| {
        let Some(o) = s.order(id).cloned() else {
            return error(404, "not_found");
        };
        let n = s.bump("orders_read");
        if o.owner != user.name {
            s.bump("orders_read_foreign");
        }
        Out::json(200, &order_body(&o, n))
    })
}

/// The control with the check done right.
fn invoice(call: &Call) -> Out {
    let Some(user) = current_user(call) else {
        return logged_out_api();
    };
    let Some(id) = call.params.get_u64("id") else {
        return error(404, "not_found");
    };
    state::with(|s| {
        let Some(o) = s.order(id).cloned() else {
            return error(404, "not_found");
        };
        if o.owner != user.name {
            s.bump("invoice_denied");
            return error(403, "forbidden");
        }
        s.bump("invoices_read");
        Out::json(
            200,
            &json!({
                "amount_cents": o.total_cents,
                "id": o.id,
                "owner": o.owner,
                "status": "paid",
            }),
        )
    })
}

fn catalog() -> Out {
    state::bump("catalog_reads");
    Out::json(
        200,
        &json!({
            "items": ITEMS.iter().map(|(n, p)| json!({"name": n, "price_cents": p})).collect::<Vec<_>>(),
        }),
    )
}

fn admin_users(call: &Call) -> Out {
    let Some(user) = current_user(call) else {
        return logged_out_api();
    };
    if user.role != "admin" {
        state::bump("admin_denied");
        return error(403, "forbidden");
    }
    state::bump("admin_users_reads");
    Out::json(
        200,
        &json!({
            "users": state::USERS.iter().enumerate().map(|(i, u)| json!({"id": i + 1, "name": u.name, "role": u.role})).collect::<Vec<_>>(),
        }),
    )
}

/// A request body read as JSON fields or as a form, whichever it is.
struct Fields {
    json: Option<Value>,
    form: Form,
}

impl Fields {
    fn parse(req: &Request, body: &[u8]) -> Self {
        let json = serde_json::from_slice::<Value>(body)
            .ok()
            .filter(Value::is_object);
        let form = if json.is_none() && !is_json(req) {
            Form::parse(body)
        } else {
            Form::default()
        };
        Self { json, form }
    }

    fn get(&self, name: &str) -> Option<String> {
        match &self.json {
            Some(j) => match j.get(name)? {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            },
            None => self.form.get(name).map(str::to_owned),
        }
    }
}

fn is_json(req: &Request) -> bool {
    req.header("content-type")
        .is_some_and(|v| String::from_utf8_lossy(v).contains("json"))
}

/// The checkout token a request presents: the header, else the field.
fn presented_checkout(req: &Request, fields: &Fields) -> Option<String> {
    req.header("x-checkout-token")
        .map(|v| String::from_utf8_lossy(v).trim().to_owned())
        .filter(|v| !v.is_empty())
        .or_else(|| fields.get("checkout_token"))
}

fn csrf_json() -> Out {
    error(403, "csrf_token_missing_or_stale")
}

fn stale_json() -> Out {
    Out::json(
        409,
        &json!({
            "error": "stale_checkout_token",
            "message": "the checkout token was already used or replaced; load the checkout page again",
        }),
    )
}

fn checkout_page(call: &Call, req: &Request) -> Out {
    use std::fmt::Write as _;
    let (Some(user), Some(session)) = (current_user(call), session_token(call)) else {
        return logged_out(req);
    };
    let token = state::with(|s| s.planted.issue(session));
    state::bump("checkout_pages");
    let Some(csrf) = issue_csrf(call) else {
        return logged_out(req);
    };
    let mut options = String::new();
    for (n, p) in ITEMS {
        let _ = write!(
            options,
            "<option value=\"{0}\">{0} ({p} cents)</option>",
            auth::esc(n)
        );
    }
    let html = format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>Checkout - testbed app</title>\n<meta name=\"csrf-token\" content=\"{csrf}\">\n</head>\n<body>\n<nav><a href=\"/app/account\">Account</a> <a href=\"/app/logout\">Sign out</a></nav>\n<p class=\"whoami\">Signed in as {who}</p>\n<h1>Checkout</h1>\n<form method=\"post\" action=\"/app/api/basket\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\">\n<input type=\"hidden\" name=\"checkout_token\" value=\"{token}\">\n<label>Item <select name=\"item\">{options}</select></label>\n<label>Quantity <input type=\"number\" name=\"qty\" value=\"1\"></label>\n<button type=\"submit\">Add to basket</button>\n</form>\n</body></html>\n",
        who = auth::esc(user.name),
    );
    Out::html(200, &html).with_header("X-CSRF-Token", csrf)
}

fn basket(call: &Call, req: &Request, body: &[u8]) -> Out {
    let (Some(_), Some(session)) = (current_user(call), session_token(call)) else {
        return logged_out_api();
    };
    let session = session.to_owned();
    let fields = Fields::parse(req, body);
    let item = fields
        .get("item")
        .and_then(|name| ITEMS.iter().find(|(n, _)| *n == name));
    let qty = fields
        .get("qty")
        .and_then(|q| q.parse::<u32>().ok())
        .filter(|q| (1..=MAX_QTY).contains(&u64::from(*q)));
    let (Some(&(item, price)), Some(qty)) = (item, qty) else {
        return error(400, "bad_basket");
    };
    let checkout = presented_checkout(req, &fields);
    let csrf = presented_token(req, &fields.form);
    let guard = guarded(call, csrf.as_deref(), "basket_requests", |s, _| {
        if !s.planted.take(&session, checkout.as_deref()) {
            s.bump("checkout_stale");
            return None;
        }
        s.bump("baskets_created");
        Some(
            s.planted
                .new_basket(&session, item, qty, price * u64::from(qty)),
        )
    });
    match guard {
        Guard::LoggedOut => logged_out_api(),
        Guard::Refused => csrf_json(),
        Guard::Done(None) => with_new_csrf(stale_json(), call),
        Guard::Done(Some(b)) => with_new_csrf(
            Out::json(
                200,
                &json!({
                    "basket_id": b.id,
                    "checkout_token": b.token,
                    "item": b.item,
                    "qty": b.qty,
                    "total_cents": b.total_cents,
                }),
            ),
            call,
        ),
    }
}

enum Confirmed {
    NoBasket,
    Stale,
    Full,
    Placed(Order, String),
}

fn confirm(call: &Call, req: &Request, body: &[u8]) -> Out {
    let (Some(_), Some(session)) = (current_user(call), session_token(call)) else {
        return logged_out_api();
    };
    let session = session.to_owned();
    let fields = Fields::parse(req, body);
    let Some(basket_id) = fields.get("basket_id") else {
        return error(400, "basket_id_missing");
    };
    let checkout = presented_checkout(req, &fields);
    let csrf = presented_token(req, &fields.form);
    let guard = guarded(call, csrf.as_deref(), "checkout_attempts", |s, user| {
        let Some(b) = s.planted.basket(&session, &basket_id).cloned() else {
            return Confirmed::NoBasket;
        };
        let current = s.planted.take(&session, checkout.as_deref());
        if !current || checkout.as_deref() != Some(b.token.as_str()) || b.placed {
            s.bump("checkout_stale");
            return Confirmed::Stale;
        }
        let Some(order) = s.add_order(user.name, &b.item, b.qty, b.total_cents) else {
            return Confirmed::Full;
        };
        s.planted.mark_placed(&b.id);
        s.bump("orders_placed");
        Confirmed::Placed(order, b.id)
    });
    match guard {
        Guard::LoggedOut => logged_out_api(),
        Guard::Refused => csrf_json(),
        Guard::Done(Confirmed::NoBasket) => with_new_csrf(error(404, "unknown_basket"), call),
        Guard::Done(Confirmed::Stale) => with_new_csrf(stale_json(), call),
        Guard::Done(Confirmed::Full) => with_new_csrf(error(503, "order_limit"), call),
        Guard::Done(Confirmed::Placed(o, basket_id)) => with_new_csrf(
            Out::json(
                200,
                &json!({
                    "basket_id": basket_id,
                    "order_id": o.id,
                    "status": "placed",
                    "total_cents": o.total_cents,
                }),
            ),
            call,
        ),
    }
}

/// The challenge page: what a bot-protection interstitial looks like, with only
/// the markers the bundled signatures key on.
const CHALLENGE_PAGE: &str = "<!DOCTYPE html>\n<html lang=\"en-US\"><head>\n<title>Just a moment...</title>\n</head>\n<body><noscript>Enable JavaScript and cookies to continue</noscript>\n<script>window._cf_chl_opt = { cType: 'managed' };</script>\n</body></html>\n";

fn client_of(req: &Request) -> String {
    req.param("client")
        .unwrap_or("anon")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect()
}

fn challenge(req: &Request) -> Out {
    let client = client_of(req);
    let first = req.param("first").and_then(|v| v.parse::<u64>().ok());
    let challenged = state::with(|s| {
        let k = s.planted.challenge_hit(&client);
        let limit = first.unwrap_or_else(|| s.planted.challenge_limit());
        let challenged = k <= limit;
        s.bump(if challenged {
            "challenge_served"
        } else {
            "challenge_passed"
        });
        challenged
    });
    if challenged {
        challenge_page()
    } else {
        Out::html(
            200,
            "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Welcome</title></head>\n<body><h1>You are through</h1><p><a href=\"/app/home\">Home</a></p></body></html>\n",
        )
    }
}

/// The challenge answer: `403`, `cf-mitigated: challenge` and the
/// interstitial. bn-nrr8: also what the active section's WAF switch answers.
pub(super) fn challenge_page() -> Out {
    Out::text(403, "text/html; charset=utf-8", CHALLENGE_PAGE)
        .with_header("cf-mitigated", "challenge".to_owned())
        .with_header("Cache-Control", "no-store".to_owned())
}

fn challenge_set(req: &Request) -> Out {
    let first = req
        .param("first")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_CHALLENGED);
    state::with(|s| {
        s.planted.challenge_first = Some(first);
        s.planted.clients.clear();
    });
    Out::json(200, &json!({ "first": first }))
}

/// The answer to `req` for matched route `call` (not the act-then-drop ones, which
/// have no answer), with the request `body`. Synchronous.
#[must_use]
pub fn handle(call: &Call, req: &Request, body: &[u8]) -> Out {
    match call.id {
        "order" => order(call),
        "invoice" => invoice(call),
        "catalog" => catalog(),
        "admin_users" => admin_users(call),
        "checkout_page" => checkout_page(call, req),
        "basket" => basket(call, req, body),
        "confirm" => confirm(call, req, body),
        "challenge" => challenge(req),
        "challenge_set" => challenge_set(req),
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// Act, then drop: read the whole request, count the action, close with no response.
async fn act_then_drop<S: Stream>(
    conn: &mut Conn<S>,
    req: &Request,
    call: &Call,
) -> io::Result<Next> {
    let mode = req.param("mode").unwrap_or("close");
    if !matches!(mode, "close" | "partial") {
        return conn
            .respond(
                req,
                400,
                &[("Content-Type", "application/json")],
                br#"{"error":"bad_mode"}"#,
            )
            .await;
    }
    conn.read_body(req, true).await?;
    state::bump(if call.id == "act_drop_post" {
        "act_drop"
    } else {
        "act_drop_get"
    });
    if mode == "partial" {
        conn.send(PARTIAL_HEAD).await?;
    }
    // The connection loop closes the stream (a FIN) when it sees `Close`.
    Ok(Next::Close)
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails or the body is over the limit.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    if matches!(call.id, "act_drop_get" | "act_drop_post") {
        return act_then_drop(conn, req, call).await;
    }
    let body = if req.method == "POST" {
        conn.read_body(req, true).await?
    } else {
        Vec::new()
    };
    let out = handle(call, req, &body);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::{documented_rows, groups, match_pattern};
    use super::super::state::test_support::serial;
    use super::*;
    use teapot_core::challenge::classify;
    use teapot_core::flow::Headers;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("planted.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }

    #[test]
    fn catalogue_rows_are_real_routes_and_exactly_one_is_the_flaw() {
        let all: Vec<_> = groups().into_iter().flatten().collect();
        for p in PLANTED {
            assert!(
                all.iter()
                    .any(|r| r.method == p.method && match_pattern(r.pattern, p.path).is_some()),
                "{} {}",
                p.method,
                p.path
            );
        }
        // Every route of this group is catalogued, except the test-only control.
        for r in ROUTES.iter().filter(|r| !r.test_only()) {
            assert!(
                PLANTED
                    .iter()
                    .any(|p| p.method == r.method && match_pattern(r.pattern, p.path).is_some()),
                "{} {}",
                r.method,
                r.pattern
            );
        }
        assert_eq!(PLANTED.iter().filter(|p| p.is_flaw()).count(), 1);
        assert_eq!(planted("idor-orders").map(Planted::is_flaw), Some(true));
        assert!(PLANTED.iter().filter(|p| p.is_control()).count() >= 4);
        for p in PLANTED {
            assert_eq!(
                p.statuses.is_some(),
                p.is_flaw() || p.is_control(),
                "{}",
                p.id
            );
        }
        let ids: Vec<_> = PLANTED.iter().map(|p| p.id).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "ids are unique");
    }

    #[test]
    fn the_challenge_answer_is_classified_by_the_bundled_signatures() {
        let _g = serial();
        let req = Request::parse(b"GET /app/challenge HTTP/1.1\r\nHost: h\r\n\r\n")
            .expect("parse")
            .expect("whole")
            .0;
        let out = challenge(&req);
        assert_eq!(out.status, 403);
        let mut headers = Headers::new();
        for (n, v) in &out.headers {
            headers.push(*n, v.as_str());
        }
        let head = &out.body[..out.body.len().min(2048)];
        let both = classify(out.status, &headers, head).expect("tagged");
        assert_eq!(both.vendor, "cloudflare");
        assert_eq!(both.signature_id, "cloudflare-mitigated");
        // The body alone is enough too, in the first 2 KiB.
        let body_only = classify(out.status, &Headers::new(), head).expect("tagged by body");
        assert_eq!(body_only.signature_id, "cloudflare-interstitial");
        // A request past N is not a challenge.
        let _ = challenge_set(&req);
        for _ in 0..DEFAULT_CHALLENGED {
            let _ = challenge(&req);
        }
        let through = challenge(&req);
        assert_eq!(through.status, 200);
        assert!(classify(200, &Headers::new(), &through.body).is_none());
    }

    #[test]
    fn tokens_are_single_use_and_replaced_by_newer_ones() {
        let mut p = PlantedState::default();
        let a = p.issue("sess-0001");
        assert_eq!(a, "chk-0001");
        let b = p.issue("sess-0001");
        assert!(!p.take("sess-0001", Some(&a)), "replaced");
        assert!(!p.take("sess-0002", Some(&b)), "another session");
        assert!(!p.take("sess-0001", Some("")));
        assert!(!p.take("sess-0001", None));
        assert!(p.take("sess-0001", Some(&b)));
        assert!(!p.take("sess-0001", Some(&b)), "used");
    }

    #[test]
    fn state_is_bounded() {
        let mut p = PlantedState::default();
        for i in 0..MAX_BASKETS * 2 {
            p.new_basket(&format!("sess-{i}"), "teapot", 1, 1);
        }
        assert_eq!(p.baskets.len(), MAX_BASKETS);
        for i in 0..MAX_SESSIONS * 2 {
            p.issue(&format!("s-{i}"));
        }
        assert_eq!(p.tokens.len(), MAX_SESSIONS);
        for i in 0..MAX_CLIENTS * 2 {
            p.challenge_hit(&format!("c{i}"));
        }
        assert_eq!(p.clients.len(), MAX_CLIENTS);
    }

    #[test]
    fn timestamps_come_from_the_counter() {
        assert_eq!(stamp(0), "2026-01-01T00:00:00Z");
        assert_eq!(stamp(61), "2026-01-01T00:01:01Z");
        assert_eq!(stamp(3_600 * 25), "2026-01-01T01:00:00Z");
    }
}
