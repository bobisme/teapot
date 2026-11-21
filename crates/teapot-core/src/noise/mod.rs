//! Noise classification at capture (plan 4, 6.6; bn-272e).
//!
//! A pure classifier over method, host, path, content type and destination
//! kind: `none`, `static` (images, fonts, css, media, by content type and
//! extension), `telemetry` (analytics and beacon hosts and paths from a
//! bundled list), `browser` (the browser's own background services: update,
//! safe browsing, connectivity checks, captive portal probes). In-scope API
//! traffic is never noise; static assets on an in-scope host are `static`.
//! The bundled list is data compiled in (core has no `toml` dependency: a
//! line-based list read with `include_str!` needs none; adding `toml` to
//! core is bn-272e's call, reported). `noise.extra` / `noise.never` come
//! from `teapot_store::config::noise`.
//!
//! Owner: bn-272e (this directory). The filter terms `noise:` and
//! `is:noise` go in `filter/` (fields, eval) and `teapot_store::filter_sql`.
