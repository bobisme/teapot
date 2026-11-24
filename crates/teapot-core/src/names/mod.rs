//! Wire names and their canonical form (plan 9.5). Pure functions over the flow
//! model; no hallpass dependency here (the gate does `parse::<HostName>()`).
//!
//! Owner: bn-2mk. Read by bn-3as, bn-3e1 and bn-2sh (`pass check`).

pub mod canonical;
pub mod extract;
pub mod public_suffix;
