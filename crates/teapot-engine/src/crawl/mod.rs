//! The crawler (plan 9.1): a job that pulls from the frontier
//! (`teapot_core::crawl`) and records everything as ordinary flows with
//! origin `crawl`.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `http/` | HTTP mode: send through `SessionSend`, parse HTML, scripts, JSON, source maps, robots.txt and sitemap.xml into the frontier | bn-32p3 |
//! | `browser/` | browser mode on a job listener: launch, cookies through CDP, explore, end | bn-11yf |
//! | `browser/driver.rs` | CDP for crawling over `crate::browser::cdp` | bn-2x2x |
//! | `browser/explore.rs` | page states and one-deep exploration | bn-1gy3 |
//! | `guess.rs` | the mode guess: what `crawl start` with no `--mode` decided from the seed page | bn-2jcp |
//! | `from_api.rs` | `--from-api`: imported API operations as frontier entries | bn-35go |
//!
//! M4, notes/m4-layout.md (bn-1d7b wrote this list).

pub mod browser;
pub mod from_api;
pub mod guess;
pub mod http;
