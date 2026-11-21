//! Challenge tagging.
//!
//! Plan 9.4, 9.5: the `StageSlot::Classify` response
//! stage, first on the response side so rules, Lua hooks and session
//! learning see the tag. It classifies every flow, relayed or originated,
//! with `teapot_core::challenge` and tags `challenge` and
//! `challenge:<vendor>`; a replay result gets a `Blocked` verdict for a
//! challenge and for `egress-blocked`; jobs count blocked per host and stop
//! work on a host after `[challenge] host-limit` consecutive blocked
//! responses. Switching to `impersonate` and clearance capture are M6.
//!
//! The stage reads at most the first 16 KiB of the decoded body: how it gets
//! that prefix without making every response body buffered is this bone's
//! design call (see notes/m4-layout.md, "Open seams").
//!
//! Owner: bn-175c. `signatures.rs` (signatures from config and Lua merged
//! into the matcher) is bn-1jao's. M4, notes/m4-layout.md.

pub mod signatures;
