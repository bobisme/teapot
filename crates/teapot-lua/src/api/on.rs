//! `t.on(event, {filter = ...}, fn)`: hook registration (plan 8.2; bn-2430).
//!
//! Records a [`crate::registrations::HookReg`] for the loader and keeps the
//! function in the state (hook role: callable by [`crate::handoff::HookRef`];
//! check role: `start`/`stop` only). The filter is compiled with the M1
//! filter language (`teapot_core::filter::parse`) at load: a bad filter, or
//! an event name not in [`crate::handoff::HookEvent::ALL`], fails the load
//! with the filter's own error or the list of valid names. Hooks of one
//! event run in load order, each seeing the previous one's edits.
//!
//! Owner: bn-2430. Installed from `api/mod.rs` under its slot.
