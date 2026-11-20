//! Window checks (plan 9.5):
//!
//! `needed` time per originated request (its total timeout), `check_window`
//! with N times the timeout before a multi-request command, and the engine's
//! own stop 2 s before `valid_until` through the stop path, rescheduled when an
//! edit moves `valid_until` earlier.
//!
//! Owner: bn-33l. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
