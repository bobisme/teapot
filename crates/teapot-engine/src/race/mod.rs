//! The race engine (plan 9.9): HTTP/1 last-byte synchronisation.
//!
//! `race(requests, n)`: reserve units for every request, macro steps
//! included (`allocator().reserve(cx, Draw::units(n))`), prepare each
//! through `SessionSend::prepare` (bn-wef0's split: session, gate, address
//! and name checks happen there), open n connections, write all but the
//! last byte of each, then the last bytes in one tight loop
//! (`send_prepared`); read every response. Flows have origin `race`
//! (`teapot_core::flow::Origin::Race`) and the job id. A race request is
//! never retried (plan 9.3). HTTP/2 single-packet is M6.
//!
//! Owner: bn-ubh3 (M5, notes/m5-layout.md). The command is bn-31fz's
//! (`crate::commands::flows_race`, job kind `race`).
