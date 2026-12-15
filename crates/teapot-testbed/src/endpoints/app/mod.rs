//! Testbed part 2: the `/app/` application (plan 12, M4).
//!
//! A routed group beside the exact table in `crate::routes` (which stays
//! exact): path parameters (`/app/api/orders/{id}`), cookies, per-run state,
//! counters every test reads, and a reset.
//!
//! | File | What | Bone |
//! |---|---|---|
//! | `router.rs` | the `/app/` route group with path parameters | bn-11nm |
//! | `state.rs` | per-run state, the counters and the reset behind `POST /app/_reset` | bn-11nm |
//! | `auth.rs` | login, logout, the authenticated area, rotating CSRF tokens | bn-3gfk |
//! | `spa.rs` | the single-page section whose API only a browser crawl reaches | bn-1lww |
//! | `planted.rs` | the IDOR, checkout with a rotating token, act-then-drop, the challenge page | bn-3qy7 |
//! | `passive.rs` | planted passive issues and clean pages (M5) | bn-1pxa |
//! | `active.rs` | planted active issues, their controls and fix switches (M5) | bn-1pp7 |
//! | `race.rs` | the coupon race, the jittery and sleeping endpoints (M5) | bn-22hg |
//! | `cookie_scope.rs` | cookie pages that let a lab test prove the CSRF check's `SameSite` memory (bn-g3fx) | bn-g3fx |
//! | `crawl_traps.rs` | links a crawler must not follow, and a page with `<base href>` | bn-2ixs |
//! | `bearer.rs` | the bearer area: pages and an API that accept only `Authorization: Bearer` (M5) | bn-3pp4 |
//! | `identity.rs` | the caller's own profile and a leaky page showing any user's | bn-28z2 |
//! | `api_docs.rs` | `OpenAPI` 3, Postman and GraphQL descriptions of a small API, with operations described and never served and served and never described (1.1) | bn-cr34 |
//! | `hidden_params.rs` | hidden debug inputs (query, body, header, cookie) with a clean and a noisy control (1.1) | bn-cr34 |
//! | `jwt.rs` | a weak-secret JWT endpoint and the classic verification mistakes, each beside a correct twin (1.1) | bn-cr34 |
//! | `hidden_noise.rs` | answers that change on their own, a redirect with a hidden input in its target, and a page a hidden input gets challenged on, for `params discover` (1.1) | bn-2bvs |
//! | `blind.rs` | endpoints whose only sign of a flaw is a callback to a loopback address a test configured (SSRF, XXE, command and template injection) | bn-283t |
//! | `csrf_refresh.rs` | a single-use token bound to a cookie beside a token-shaped constant, and a token that never changes (1.1) | bn-3nsj |
//!
//! bn-11nm owns this file and the hook into `crate::routes`. M4,
//! notes/m4-layout.md (bn-1d7b wrote this list); M5 rows bn-2qw2,
//! notes/m5-layout.md.

pub mod active;
pub mod auth;
pub mod bearer;
pub mod cookie_scope;
pub mod crawl_traps;
pub mod passive;
pub mod planted;
pub mod race;
pub mod router;
pub mod spa;
pub mod state;

// M6 (notes/m6-layout.md): ownership in each module.
pub mod challenge;
pub mod demo;
// bn-35jk: fixtures for the third-party validation gaps G5 to G8.
pub mod gaps;
// bn-28z2: pages that name a user (own profile, a leaky one).
pub mod identity;
// M6.5 (notes/m6-5-layout.md): fixtures for release 1.1, ownership in each module.
// bn-cr34: API descriptions, hidden inputs and JWT verifiers.
pub mod api_docs;
pub mod hidden_params;
pub mod jwt;
// bn-2bvs: noise and a redirect for params discover.
pub mod hidden_noise;
// bn-3nsj: forms for the CSRF refresh of sends without a named session.
pub mod csrf_refresh;
// bn-3bhm: second-order fixtures (gap G11): saved on one request, shown on another page.
pub mod stored;
// bn-283t: blind fixtures: a callback is the only sign of the flaw.
pub mod blind;
