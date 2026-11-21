//! `scripts check`: syntax and API errors without running anything (plan
//! 8.3, risk 12; bn-26nu).
//!
//! Compiles each file; runs its top level in a throwaway state built with
//! [`crate::api::Role::Lint`], under the instruction limit, with no engine
//! access, where file and network libraries are stubs that record the call.
//! Validates event names, filters, command specs and `t.` fields (nearest
//! names from [`crate::api::reference::REFERENCE`]). A static pass warns
//! when a global is written in one role and read in the other (a heuristic,
//! and the output says so), naming `t.store`.
//!
//! Owner: bn-26nu.
