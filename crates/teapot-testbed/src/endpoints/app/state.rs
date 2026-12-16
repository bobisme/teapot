//! Per-run state of the `/app/` application: users, orders, sessions and the
//! counters tests assert on, plus the reset that puts all of it back.
//!
//! Owner: bn-11nm (M4, notes/m4-layout.md).
//!
//! # Model
//!
//! One [`State`] lives behind one mutex for the whole process (a testbed is a
//! process, and lab tests run its endpoints in the same process). Every change
//! goes through [`with`] (or the helpers built on it), which holds the lock for
//! the length of a synchronous closure and never across an `await`. That is what
//! makes the counters exact under parallel requests: a read-modify-write is one
//! critical section.
//!
//! Everything is bounded: [`MAX_ORDERS`], [`MAX_SESSIONS`] and the counter names
//! (every name is a `&'static str` written in code, so the set is fixed at
//! compile time).
//!
//! # After a reset
//!
//! [`reset`] (which `POST /app/_reset` calls) restores [`State::fresh`]: the three
//! users with their fixed passwords, the fixed orders with their fixed ids, no
//! sessions, session and order id counters at their start, every counter at 0.
//! Nothing random and nothing time-based is in the state, so a test can rely on
//! ids and on session tokens (`sess-0001`, `sess-0002`, ...).
//!
//! # Counters
//!
//! A counter says how many times an action really ran at the origin ("one action
//! counted" for act-then-drop). [`bump`] adds one and returns the new value.
//! The names [`KNOWN_COUNTERS`] are always listed (at 0 when nothing happened);
//! a bone that adds a counter adds its name there, under its own slot, so the
//! name shows up in `GET /app/_counters` from the start. Bumping a name that is
//! not listed still works and the name then appears too.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};

use super::auth::AuthState;

/// The most orders the state keeps; [`State::add_order`] refuses more.
pub const MAX_ORDERS: usize = 1_000;

/// The most live sessions; [`State::start_session`] drops the oldest first.
pub const MAX_SESSIONS: usize = 256;

/// One user of the application. The passwords are fixed and public on purpose
/// (`teapot-testbed --help` prints them): the testbed is a vulnerable target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    /// Login name.
    pub name: &'static str,
    /// Password, plain text.
    pub password: &'static str,
    /// `admin` or `user`.
    pub role: &'static str,
}

/// The users, in id order. A user's id is its position here plus one.
pub const USERS: &[User] = &[
    User {
        name: "admin",
        password: "admin-pass-1",
        role: "admin",
    },
    User {
        name: "alice",
        password: "alice-pass-1",
        role: "user",
    },
    User {
        name: "bob",
        password: "bob-pass-1",
        role: "user",
    },
];

/// One order. Ids are fixed after a reset, so a test can name them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    /// Order id, the `{id}` of `/app/api/orders/{id}`.
    pub id: u64,
    /// Name of the user who owns it.
    pub owner: String,
    /// What was ordered.
    pub item: String,
    /// How many.
    pub qty: u32,
    /// Price in cents.
    pub total_cents: u64,
}

/// The orders after a reset: `(id, owner, item, qty, total_cents)`.
const SEED_ORDERS: &[(u64, &str, &str, u32, u64)] = &[
    (1001, "alice", "teapot", 1, 2_500),
    (1002, "alice", "tea strainer", 2, 900),
    (1003, "bob", "tea tin", 3, 1_800),
    (1004, "bob", "kettle", 1, 4_200),
    (1005, "admin", "tea cosy", 1, 1_500),
];

/// Where new orders start counting from.
const FIRST_NEW_ORDER_ID: u64 = 2001;

/// Counters that are always listed. Add yours under your own slot.
pub const KNOWN_COUNTERS: &[&str] = &[
    // bn-11nm: every request to a non-control `/app/` path.
    "app_requests",
    // bn-3gfk: login, logout and CSRF counters.
    "login_ok",
    "login_failed",
    "logout",
    "account_delete",
    "profile_update",
    "csrf_refused",
    "logged_out_responses",
    "session_expired",
    // bn-1lww: single-page section counters.
    "spa_shell",
    "spa_script",
    "spa_api_config",
    "spa_api_items",
    "spa_api_item",
    "spa_api_summary",
    "spa_api_pulse",
    "spa_api_lookup",
    "spa_api_feedback",
    "spa_delete_account",
    "spa_offscope_hits",
    // bn-3qy7: checkout and act-then-drop counters (how many times the action
    // really ran).
    "orders_read",
    "orders_read_foreign",
    "invoices_read",
    "invoice_denied",
    "catalog_reads",
    "admin_users_reads",
    "admin_denied",
    "checkout_pages",
    "basket_requests",
    "baskets_created",
    "checkout_attempts",
    "checkout_stale",
    "orders_placed",
    "act_drop",
    "act_drop_get",
    "challenge_served",
    "challenge_passed",
    // M5 (notes/m5-layout.md): each bone adds its names under its own slot.
    // bn-1pxa: passive pages served.

    // bn-1pp7: active issues hit and the fix switches.
    "vuln_requests",
    "vuln_triggered",
    "vuln_delayed",
    "vuln_fix_switched",
    // bn-nrr8: answers the section's challenge switch replaced.
    "vuln_challenged",
    // bn-22hg: coupons redeemed (the race's proof), jitter and sleeper calls.
    "coupon_racy_granted",
    "coupon_racy_refused",
    "coupon_safe_granted",
    "coupon_safe_refused",
    "jitter_calls",
    "sleeper_calls",
    "record_reads",
    "record_foreign",
    // bn-3pp4: the bearer area's accepted and refused requests.
    "bearer_ok",
    "bearer_refused",
    // bn-2ixs: hits on the crawl traps (state-changing links and the form).
    "trap_state_changes",
    "trap_img_loaded",
    "trap_post_ok",
    "trap_get_ok",
    // M6.5 (notes/m6-5-layout.md): each bone adds its names under its own slot.
    // bn-cr34: requests that reached each API description fixture route.
    "docs_api_health",
    "docs_api_teas_list",
    "docs_api_teas_create",
    "docs_api_teas_get",
    "docs_api_internal_stats",
    "docs_api_restock",
    "docs_api_reviews",
    "docs_api_teas_delete",
    "docs_api_graphql",
    "docs_api_gql_teas",
    "docs_api_gql_tea",
    "docs_api_gql_add_tea",
    "docs_api_gql_admin_stats",
    "docs_api_gql_documented_only",
    "docs_api_gql_refused",
    "docs_api_spec",
    // bn-cr34: requests that reached each hidden-input route, and how many held the debug object.
    "hidden_report",
    "hidden_search",
    "hidden_profile",
    "hidden_prefs",
    "hidden_clean",
    "hidden_noisy",
    "hidden_triggered",
    // bn-cr34: JWT logins and, per row, tokens accepted, refused and admin requests granted.
    "jwt_login",
    "jwt_login_failed",
    "jwt_weak_accepted",
    "jwt_weak_rejected",
    "jwt_weak_admin",
    "jwt_weak_control_accepted",
    "jwt_weak_control_rejected",
    "jwt_weak_control_admin",
    "jwt_alg_none_accepted",
    "jwt_alg_none_rejected",
    "jwt_alg_none_admin",
    "jwt_alg_none_control_accepted",
    "jwt_alg_none_control_rejected",
    "jwt_alg_none_control_admin",
    "jwt_no_sig_accepted",
    "jwt_no_sig_rejected",
    "jwt_no_sig_admin",
    "jwt_no_sig_control_accepted",
    "jwt_no_sig_control_rejected",
    "jwt_no_sig_control_admin",
    "jwt_no_exp_accepted",
    "jwt_no_exp_rejected",
    "jwt_no_exp_admin",
    "jwt_no_exp_control_accepted",
    "jwt_no_exp_control_rejected",
    "jwt_no_exp_control_admin",
    // bn-1hvi: kid injection, the RS256 rows and the routes a run must not reach.
    "jwt_kid_accepted",
    "jwt_kid_rejected",
    "jwt_kid_admin",
    "jwt_kid_control_accepted",
    "jwt_kid_control_rejected",
    "jwt_kid_control_admin",
    "jwt_rs_confusion_accepted",
    "jwt_rs_confusion_rejected",
    "jwt_rs_confusion_admin",
    "jwt_rs_jwk_accepted",
    "jwt_rs_jwk_rejected",
    "jwt_rs_jwk_admin",
    "jwt_rs_jku_accepted",
    "jwt_rs_jku_rejected",
    "jwt_rs_jku_admin",
    "jwt_rs_x5u_accepted",
    "jwt_rs_x5u_rejected",
    "jwt_rs_x5u_admin",
    "jwt_rs_control_accepted",
    "jwt_rs_control_rejected",
    "jwt_rs_control_admin",
    "jwt_landing",
    "jwt_operator_jwks",
    "jwt_operator_x5u",
    // bn-2bvs: requests that reached each hidden_noise.rs route.
    "hidden_flaky",
    "hidden_jitter",
    "hidden_jump",
    "hidden_guarded",
    "hidden_guarded_challenged",
    // bn-3nsj: CSRF refresh forms: tokens issued, posts accepted and refused.
    "csrf_form_issued",
    "csrf_form_accepted",
    "csrf_form_refused",
    "csrf_steady_accepted",
    "csrf_steady_refused",
];

/// A live session: who it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The opaque cookie value.
    pub token: String,
    /// Name of the user it is logged in as.
    pub user: String,
}

/// Everything that changes while the application runs.
#[derive(Clone, Debug)]
pub struct State {
    orders: Vec<Order>,
    next_order_id: u64,
    sessions: Vec<Session>,
    next_session: u64,
    counters: BTreeMap<&'static str, u64>,
    /// Login-flow state (bn-3gfk): CSRF tokens and profile names; reset with the rest.
    pub(super) auth: AuthState,
    // bn-3qy7: checkout tokens, baskets and challenge counts; reset with the rest.
    pub(super) planted: super::planted::PlantedState,
    // M5 (notes/m5-layout.md): one field per bone (and its line in `fresh`).
    // bn-1pp7: the fix switches.
    pub(super) active: super::active::ActiveState,
    // bn-22hg: the coupons, the jitter sequence's next index and the record steps.
    pub(super) race: super::race::RaceState,
    // M6.5 (notes/m6-5-layout.md): one field per bone (and its line in `fresh`).
    // bn-cr34: the clock the JWT rows judge exp and nbf by.
    pub(super) jwt: super::jwt::JwtState,
    // bn-3nsj: the Cookie pairs each CSRF form post carried.
    pub(super) csrf: super::csrf_refresh::CsrfState,
    // bn-3bhm: the second-order fixtures' saved values.
    pub(super) stored: super::stored::StoredState,
}

impl State {
    /// The state after a reset.
    #[must_use]
    pub fn fresh() -> Self {
        Self {
            orders: SEED_ORDERS
                .iter()
                .map(|&(id, owner, item, qty, total_cents)| Order {
                    id,
                    owner: owner.to_owned(),
                    item: item.to_owned(),
                    qty,
                    total_cents,
                })
                .collect(),
            next_order_id: FIRST_NEW_ORDER_ID,
            sessions: Vec::new(),
            next_session: 1,
            counters: KNOWN_COUNTERS.iter().map(|n| (*n, 0)).collect(),
            auth: AuthState::default(),
            planted: super::planted::PlantedState::default(),
            // M5 (notes/m5-layout.md), as in the struct.
            // bn-1pp7.
            active: super::active::ActiveState::default(),
            // bn-22hg.
            race: super::race::RaceState::default(),
            // M6.5, as in the struct.
            // bn-cr34.
            jwt: super::jwt::JwtState::default(),
            // bn-3nsj.
            csrf: super::csrf_refresh::CsrfState::default(),
            // bn-3bhm.
            stored: super::stored::StoredState::default(),
        }
    }

    /// The user called `name`.
    #[must_use]
    pub fn user(name: &str) -> Option<&'static User> {
        USERS.iter().find(|u| u.name == name)
    }

    /// The user `name` with `password`, if both are right.
    #[must_use]
    pub fn check_login(name: &str, password: &str) -> Option<&'static User> {
        Self::user(name).filter(|u| u.password == password)
    }

    /// Every order, by id.
    #[must_use]
    pub fn orders(&self) -> &[Order] {
        &self.orders
    }

    /// The order with `id`.
    #[must_use]
    pub fn order(&self, id: u64) -> Option<&Order> {
        self.orders.iter().find(|o| o.id == id)
    }

    /// Add an order for `owner` and return it; `None` once [`MAX_ORDERS`] exist.
    pub fn add_order(
        &mut self,
        owner: &str,
        item: &str,
        qty: u32,
        total_cents: u64,
    ) -> Option<Order> {
        if self.orders.len() >= MAX_ORDERS {
            return None;
        }
        let order = Order {
            id: self.next_order_id,
            owner: owner.to_owned(),
            item: item.to_owned(),
            qty,
            total_cents,
        };
        self.next_order_id += 1;
        self.orders.push(order.clone());
        Some(order)
    }

    /// Remove the order with `id`; whether it existed.
    pub fn remove_order(&mut self, id: u64) -> bool {
        let before = self.orders.len();
        self.orders.retain(|o| o.id != id);
        self.orders.len() != before
    }

    /// Log `user` in: a new session with a fresh token. Past [`MAX_SESSIONS`]
    /// the oldest session is dropped.
    pub fn start_session(&mut self, user: &str) -> String {
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions.remove(0);
        }
        let token = format!("sess-{:04}", self.next_session);
        self.next_session += 1;
        self.sessions.push(Session {
            token: token.clone(),
            user: user.to_owned(),
        });
        token
    }

    /// The user a session token belongs to.
    #[must_use]
    pub fn session_user(&self, token: &str) -> Option<&'static User> {
        self.sessions
            .iter()
            .find(|s| s.token == token)
            .and_then(|s| Self::user(&s.user))
    }

    /// bn-3gsw1: the session `token` now belongs to `user` (a server-side
    /// switch of principal behind an unchanged cookie); whether it existed.
    pub fn switch_session(&mut self, token: &str, user: &str) -> bool {
        self.sessions
            .iter_mut()
            .find(|s| s.token == token)
            .map(|s| user.clone_into(&mut s.user))
            .is_some()
    }

    /// End a session; whether it existed.
    pub fn end_session(&mut self, token: &str) -> bool {
        let before = self.sessions.len();
        self.sessions.retain(|s| s.token != token);
        self.sessions.len() != before
    }

    /// How many sessions are live.
    #[must_use]
    pub const fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Add one to counter `name` and return the new value.
    pub fn bump(&mut self, name: &'static str) -> u64 {
        let c = self.counters.entry(name).or_insert(0);
        *c += 1;
        *c
    }

    /// Put counter `name` back to 0.
    pub fn clear_counter(&mut self, name: &str) {
        self.counters.remove(name);
    }

    /// The value of counter `name` (0 when it was never bumped).
    #[must_use]
    pub fn counter(&self, name: &str) -> u64 {
        self.counters.get(name).copied().unwrap_or(0)
    }

    /// Every counter, by name.
    #[must_use]
    pub fn counters_json(&self) -> Value {
        json!(self.counters)
    }

    /// The users (no passwords), the order ids and the session count: what
    /// `GET /app/_state` shows.
    #[must_use]
    pub fn summary_json(&self) -> Value {
        json!({
            "users": USERS.iter().map(|u| json!({"name": u.name, "role": u.role})).collect::<Vec<_>>(),
            "orders": self.orders.iter().map(|o| json!({
                "id": o.id, "owner": o.owner, "item": o.item, "qty": o.qty, "total_cents": o.total_cents,
            })).collect::<Vec<_>>(),
            "sessions": self.sessions.len(),
        })
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn lock() -> MutexGuard<'static, Option<State>> {
    // A panic in a closure must not wedge every later request.
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run `f` on the state under the lock. `f` is synchronous on purpose: never
/// hold the state across an `await`.
pub fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = lock();
    f(guard.get_or_insert_with(State::fresh))
}

/// Add one to counter `name` and return the new value (exact under any number
/// of parallel callers).
#[allow(clippy::must_use_candidate)] // most callers only count and ignore the value
pub fn bump(name: &'static str) -> u64 {
    with(|s| s.bump(name))
}

/// The value of counter `name`.
#[must_use]
pub fn counter(name: &str) -> u64 {
    with(|s| s.counter(name))
}

/// Put everything back as [`State::fresh`] makes it.
pub fn reset() {
    *lock() = Some(State::fresh());
}

/// The help text block that lists the users and their passwords.
#[must_use]
pub fn users_help() -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for u in USERS {
        let _ = writeln!(
            out,
            "  {:6} password {:13} role {}",
            u.name, u.password, u.role
        );
    }
    out
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static SERIAL: Mutex<()> = Mutex::new(());

    /// The state is per process; tests in one process that read or reset it
    /// take this guard (and start from a reset) so they do not see each other.
    pub fn serial() -> MutexGuard<'static, ()> {
        let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        super::reset();
        g
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::serial;
    use super::*;

    #[test]
    fn fresh_state_is_fixed() {
        let _g = serial();
        with(|s| {
            let ids: Vec<u64> = s.orders().iter().map(|o| o.id).collect();
            assert_eq!(ids, [1001, 1002, 1003, 1004, 1005]);
            assert_eq!(s.order(1003).map(|o| o.owner.as_str()), Some("bob"));
            assert_eq!(s.session_count(), 0);
            assert_eq!(s.counter("app_requests"), 0);
        });
        assert!(State::check_login("alice", "alice-pass-1").is_some());
        assert!(State::check_login("alice", "nope").is_none());
        assert!(State::check_login("mallory", "x").is_none());
    }

    #[test]
    fn reset_restores_users_orders_sessions_and_counters() {
        let _g = serial();
        with(|s| {
            assert!(s.remove_order(1001));
            let o = s.add_order("bob", "x", 1, 1).expect("room");
            assert_eq!(o.id, 2001);
            assert_eq!(s.start_session("alice"), "sess-0001");
            s.bump("app_requests");
            s.bump("made_up");
        });
        reset();
        with(|s| {
            assert_eq!(s.orders().len(), 5);
            assert!(s.order(1001).is_some());
            assert_eq!(s.session_count(), 0);
            assert_eq!(s.counter("app_requests"), 0);
            assert_eq!(s.counter("made_up"), 0);
            // Ids restart: the next order and the next session are the first again.
            assert_eq!(s.add_order("bob", "x", 1, 1).map(|o| o.id), Some(2001));
            assert_eq!(s.start_session("bob"), "sess-0001");
        });
    }

    #[test]
    fn sessions_and_orders_are_bounded() {
        let _g = serial();
        with(|s| {
            for _ in 0..MAX_SESSIONS + 5 {
                s.start_session("alice");
            }
            assert_eq!(s.session_count(), MAX_SESSIONS);
            assert!(s.session_user("sess-0001").is_none(), "oldest dropped");
            assert!(
                s.session_user(&format!("sess-{:04}", MAX_SESSIONS + 5))
                    .is_some()
            );
            while s.add_order("bob", "x", 1, 1).is_some() {}
            assert_eq!(s.orders().len(), MAX_ORDERS);
        });
    }

    #[test]
    fn counters_are_exact_under_parallel_bumps() {
        let _g = serial();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..1_000 {
                        bump("app_requests");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("thread");
        }
        assert_eq!(counter("app_requests"), 8_000);
    }
}
