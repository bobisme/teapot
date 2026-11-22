//! `--at` specs and raw templates with markers.
//!
//! Specs: `query:id`, `json:user.role`,
//! `cookie:sid`, `header:X-Api`, `path:2`, `xml:/a/b` parsed to points of a
//! request, with nearest-name errors; a raw request with `§...§` markers
//! parsed into positions (`fuzz start --raw <file>`). Used by `fuzz start
//! --at`, `scan start --points` and `flows race`.
//!
//! Owner: bn-3ig5 (M5, notes/m5-layout.md).
