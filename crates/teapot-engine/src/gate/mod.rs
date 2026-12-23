//! The hallpass gate (plan 1.5, 9.5): no connection the attached pass does not
//! permit.
//!
//! - `load`: where the pass comes from and loading it once at start.
//! - `decide`: the [`Gate`]: the request-level check ([`Gate::check_request`],
//!   giving a [`Permit`]) and the address-level check (the connector's
//!   `Admit`), each question asked of the start pass and the current pass.
//! - `pipeline`: the gate as the flow pipeline's `RequestGate`.
//! - `relay`: provenance and `pass.relay`.
//! - `refusal`: the typed refusal the proxy loop turns into a local 403.
//! - `watch`: the one-second re-read and the judgement of an edit.
//! - `lease`: long-lived connections end when the pass no longer allows
//!   them (bn-2iq).
//! - `diff`: what an edit widens or narrows.
//! - `status`: the report for `pass show` and `proxy status`.
//!
//! Owner: bn-3e1.

pub mod decide;
pub mod diff;
pub mod lease;
pub mod load;
pub mod pipeline;
pub mod refusal;
pub mod relay;
pub mod scope;
pub(crate) mod start;
pub mod status;
pub mod watch;
pub mod window;

pub use decide::{Gate, GateSettings, Permit};
pub use lease::{Lease, RevokeReason, Revoked};
pub use refusal::{Refusal, RefusalCode};
pub use relay::{Provenance, RelayPolicy};
