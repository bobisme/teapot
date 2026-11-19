//! `config.toml`: load into a TOML table, section access, atomic rewrite (temp
//! file, sync, rename).
//!
//! Each section's keys are typed in that section's own file and read from the
//! table, so adding a section never edits a shared struct.
//!
//! Owner: bn-2my (load, atomic rewrite). Commands that set keys: bn-lxs.

pub mod browser;
pub mod budget;
pub mod hosts;
pub mod ignore;
pub mod pass;
pub mod proxy;
pub mod writer;
