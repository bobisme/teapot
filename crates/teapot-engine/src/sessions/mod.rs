//! Sessions in the engine (plan 6.5, 9.3).
//!
//! The contract every sender uses is `SessionSend` (bn-wef0): a send that
//! names a session gets its cookies (the jar for the final URL, replacing
//! the flow's own `Cookie` header), its extra headers, and on the response
//! its `Set-Cookie`s are learned into the jar; the flow's `session` column
//! is set. `anon` strips `Cookie`, `Authorization` and the extra header
//! names. A paused session refuses with `session-paused` and the evidence.
//! Replay, `requests send`, the crawl, `authz compare`, macro steps and
//! script sends all go through it; the retry rules (bn-k64x, `sender.rs`)
//! wrap the same call later without changing its signature, so the
//! consumers do not wait for them.
//!
//! A session applies only to traffic teapot originates and to job-listener
//! traffic; relayed traffic is never edited by a session (lead decision).
//! Session cookies reach the crawl browser through CDP `Network.setCookie`
//! (bn-11yf), not by editing its requests.
//!
//! Owner: bn-wef0 (this file and `stage.rs`). The files beside it:
//!
//! | File | What | Bone |
//! |---|---|---|
//! | `stage.rs` | the `StageSlot::Session` stage: apply on requests, learn on responses | bn-wef0 |
//! | `logged_out.rs` | evaluate the rule on every response sent with a session; the logged-out event; the `sessions check` probe | bn-2pcb |
//! | `sender.rs` | one login and one retry on a clear logged-out response; pause on repeat; a job's GET/HEAD with an unknown outcome retried once | bn-k64x |
//! | `login.rs` | one login at a time per session (generation counter) through the macro runner | bn-k64x |
//! | `csrf.rs` | track tokens per session; substitute the latest; fetch the source page once | bn-1143 |
//! | `capture.rs` | `sessions capture`: wait for the next login on the main listener | bn-17hn |
//!
//! M4, notes/m4-layout.md.

pub mod capture;
pub mod csrf;
pub mod logged_out;
pub mod login;
pub mod sender;
pub mod stage;
