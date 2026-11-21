//! `crawl start <url>|--from '<filter>'`, `crawl status [<job>]`, `crawl
//! stop [<job>]`: types (plan 7.1, 7.2, 9.1).
//!
//! `start` takes `--mode http|browser` (default: the guess, bn-3572),
//! `--headed` (browser mode), `--session`, `--forms get|all` (POST forms
//! only with `all`; lead decision), `--max-requests`, `--max-time`,
//! `--depth`, `--max-pages`, `--rate`, `--wait`, `--dry-run`. The result:
//! pages, shapes, refused by reason, avoided, blocked hosts, units, and the
//! `sitemap show` command; browser mode adds states, actions, the
//! own-traffic count, never-quiet pages and the sandbox report.
//!
//! Owner: bn-32p3, who writes every argument above, including `--mode` and
//! `--headed`; bn-11yf (browser mode) and bn-3572 (the guess) change only
//! the handler (`teapot-engine::commands::crawl`). M4, notes/m4-layout.md.
