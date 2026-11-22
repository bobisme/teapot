//! The minimiser's driver (plan 9.7), sans-io.
//!
//! Delta debugging over a list
//! of removable items (headers, cookies, parameters, body fields), asking a
//! `Judge` whether a candidate still shows the condition. Bounded by a
//! request count given by the caller (`flows minimise --max-requests`,
//! default 64; a scan's reproductions by its own budget); a run that hits
//! the bound ends `not minimised` with what it had.
//!
//! Owner: bn-ouj1 (M5, notes/m5-layout.md).
