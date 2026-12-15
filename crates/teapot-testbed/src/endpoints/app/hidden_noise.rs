//! Noise, a redirect and a challenge for `params discover` (bn-2bvs).
//!
//! Answers that change on their own, which a discovery run must call
//! inconclusive and never a find, a redirect whose target a run must never
//! follow, and a page that answers a challenge to one input, which must end
//! a run at once.
//!
//! Owner: bn-2bvs (notes/m6-5-layout.md). Reader: the `params discover`
//! tests.
//!
//! `hidden_params.rs` has a `noisy` control, but its noise is a request id
//! and a time: the response differ masks both (volatile keys), so a run over
//! it rightly says `none`. The noise here is in a field the differ compares.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/hidden/flaky` | Control: ignores every input; every third answer adds a `notice` |
//! | `GET /app/hidden/jitter` | Control: ignores every input; every fourth answer adds a `notice` |
//! | `GET /app/hidden/jump` | PLANTED hidden query input `debug`: a 302 to the query's `next`, with `debug=1` added when the input is there |
//! | `GET /app/hidden/guarded` | PLANTED hidden query input `debug`: the bot-protection challenge (`planted.rs`'s page) when it is there, else a plain page |
//!
//! `flaky` changes within any three answers in a row, so the three
//! unmodified controls of a run never agree (`unstable-baseline`). `jitter`
//! can pass the controls and then change on a batch: its halves do not, so
//! the run says `interaction`, or a single name changes and its
//! confirmation does not (`unconfirmed`). Two answers in a row never both
//! change, so no name is ever confirmed.
//!
//! `jump` names its own target, `next`, in its `Location` header and body;
//! the hidden input changes only that target. A run finds `debug` from the
//! changed header, and must not send a request to `next`.
//!
//! `guarded` is a WAF in front of a page: the input trips it, and every
//! answer to a request with it is the `403` challenge the bundled
//! signatures match. A run whose control or probe meets it ends there
//! (`challenged`), with nothing found and nothing tried around it.
//!
//! # Counters
//!
//! [`COUNTERS`]: `hidden_flaky`, `hidden_jitter`, `hidden_jump`,
//! `hidden_guarded`, counting requests that reached each, and
//! `hidden_guarded_challenged`, the challenges `guarded` answered. All go
//! back to 0 on `POST /app/_reset`.

use std::io;

use serde_json::json;

use super::auth::Out;
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The hidden query parameter of `jump`.
pub const HIDDEN_QUERY: &str = "debug";

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/hidden/flaky",
        "flaky",
        "control: ignores every input, every third answer differs",
    ),
    AppRoute::new(
        "GET",
        "/app/hidden/jitter",
        "jitter",
        "control: ignores every input, every fourth answer differs",
    ),
    AppRoute::new(
        "GET",
        "/app/hidden/jump",
        "jump",
        "PLANTED hidden query input debug, in a redirect's target",
    ),
    AppRoute::new(
        "GET",
        "/app/hidden/guarded",
        "guarded",
        "PLANTED hidden query input debug, which a challenge answers",
    ),
];

/// The counter names of this module; each is listed in `state::KNOWN_COUNTERS`.
pub const COUNTERS: &[&str] = &[
    "hidden_flaky",
    "hidden_jitter",
    "hidden_jump",
    "hidden_guarded",
    "hidden_guarded_challenged",
];

/// The page of `flaky` and `jitter`: a `notice` when `n` is a multiple of
/// `every`.
fn noisy(page: &str, n: u64, every: u64) -> Out {
    let mut body = json!({ "page": page, "items": 3 });
    if n.is_multiple_of(every) {
        body["notice"] = json!("cache warming");
    }
    Out::json(200, &body)
}

/// The answer to `call`.
#[must_use]
pub fn handle(call: &Call, req: &Request) -> Out {
    match call.id {
        "flaky" => noisy("flaky", state::bump("hidden_flaky"), 3),
        "jitter" => noisy("jitter", state::bump("hidden_jitter"), 4),
        "jump" => {
            state::bump("hidden_jump");
            let next = req.param("next").unwrap_or("/app/hidden/clean");
            let hidden = req.param(HIDDEN_QUERY).is_some_and(|v| !v.is_empty());
            let to = if hidden {
                let joint = if next.contains('?') { '&' } else { '?' };
                format!("{next}{joint}debug=1")
            } else {
                next.to_owned()
            };
            Out::redirect(302, &to)
        }
        "guarded" => {
            state::bump("hidden_guarded");
            if req.param(HIDDEN_QUERY).is_some() {
                state::bump("hidden_guarded_challenged");
                super::planted::challenge_page()
            } else {
                Out::json(200, &json!({ "page": "guarded", "items": 3 }))
            }
        }
        _ => Out::text(500, "text/plain", "unrouted\n"),
    }
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let _ = conn.read_body(req, true).await?;
    let out = handle(call, req);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::super::state::KNOWN_COUNTERS;
    use super::*;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("hidden_noise.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        for name in COUNTERS {
            assert!(KNOWN_COUNTERS.contains(name), "{name}");
        }
    }

    /// Any three answers in a row of `flaky` hold one notice; two in a row
    /// of `jitter` never both do.
    #[test]
    fn the_noise_has_its_period() {
        let notice = |out: &Out| String::from_utf8_lossy(&out.body).contains("notice");
        for start in 1..20 {
            let three: Vec<bool> = (start..start + 3)
                .map(|n| notice(&noisy("flaky", n, 3)))
                .collect();
            assert_eq!(three.iter().filter(|b| **b).count(), 1, "{start}");
            let two = (start..start + 2).filter(|n| notice(&noisy("jitter", *n, 4)));
            assert!(two.count() <= 1, "{start}");
        }
    }
}
