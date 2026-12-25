//! The proxy engine: listener, TLS and CA, connection tasks, upstream pool with
//! the hallpass gate, replay client, crawler, scanner, fuzzer, sessions, macros
//! and the event bus. This is the only crate that does proxy network I/O, and it
//! does so on asupersync. It must not depend on frankentui or contain UI code.
//!
//! Production code depends on the `Clock`, `Resolve` and `Dial` traits in
//! `clock`, `upstream::resolve` and `upstream::dial`; teapot-lab implements them
//! for tests. Lab-runtime tests live in `tests/lab/` (see `Cargo.toml`). Module
//! owners for M1 are listed in `notes/m1-layout.md`.

pub mod allocator;
// bn-1r35 (M6.5, notes/m6-5-layout.md): the URL form of `api import`.
pub mod api_fetch;
pub mod approval;
// M4 (notes/m4-layout.md, bn-1d7b): authz, challenge, crawl, discovery, jobs,
// macros, modes, sessions; owners in each module's file.
// M5 (notes/m5-layout.md, bn-2qw2): checks, findings, fuzz, leads, minimise,
// race, scan; owners in each module's file.
pub mod authz;
pub mod browser;
pub mod ca;
pub mod capture;
pub mod challenge;
pub mod checks;
pub mod child_env;
pub mod clock;
pub mod commands;
pub mod connect;
pub mod crawl;
pub mod demo_containment;
pub mod discovery;
pub mod dispatch;
mod end_watch;
pub mod enforce;
pub mod engine;
pub mod findings;
pub mod fuzz;
pub mod gate;
pub mod intercept;
pub mod jobs;
pub mod leads;
pub mod listener;
// M3 (notes/m3-layout.md): the Lua host (bn-3pqx; files owned per its table).
pub mod lua;
pub mod macros;
pub mod minimise;
pub mod modes;
// bn-272e: noise classification at capture.
pub mod noise;
pub mod obs;
// bn-a4rr: the out-of-band interaction server's one client.
pub mod oob;
// bn-283t: the blind checks' labels, sends and verdicts.
pub mod oob_blind;
pub mod oob_identity;
mod operator_edit;
pub mod passthrough;
pub mod pipeline;
pub mod policy_lock;
pub mod prefixed;
pub mod race;
pub mod relay;
pub mod replay;
pub mod rules;
pub mod runtime;
pub mod scan;
// bn-1wd5: the scope suggestion.
mod plain_text;
// bn-12nr: every printed command, read by real shells.
#[cfg(test)]
mod printed_quoting;
pub mod scope_suggest;
pub mod sessions;
pub mod setup_listener;
pub mod setup_page;
mod spawn_retry;
pub mod start_watch;
pub mod stop;
pub mod stream;
pub mod test_owner;
pub mod text;
pub mod tls;
pub mod tunnel;
pub mod upstream;
pub mod websocket;

// M6 (notes/m6-layout.md): ownership in each module.
pub mod clearance;
pub mod h2;
pub mod socks;

// M6.5 (notes/m6-5-layout.md): ownership in each module.
// bn-2bvs: the `params discover` job.
pub mod params_discover;
// bn-1hvi: the `token attack` job, and the one send of a job from a stored
// flow that it and `params discover` share.
pub mod job_send;
pub mod token_attack;
// bn-2r2w: the one send of `token edit|sign --apply`.
pub mod token_apply;
