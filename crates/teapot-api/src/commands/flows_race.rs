//! `flows race`: types.
//!
//! `flows race <id> [--times N] [--with <id>...] [--macro NAME --step N]
//! [--once] [--success <filter>]`: types (plan 9.9). Job kind `race`. The
//! result is a grouped table (status, body similarity class, count, flows);
//! `--once` records a `race-condition` finding when more than one response
//! is in the success class. A non-GET/HEAD request needs `--yes`;
//! `--dry-run` shows the units, macro steps included.
//!
//! Owner: bn-31fz (M5, notes/m5-layout.md).
