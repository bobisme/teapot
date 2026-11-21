//! The scope offer and the colour of suggested hosts (plan 4; bn-11e7).
//!
//! When scope is empty and a suggestion exists, one line ("Scope is empty.
//! Add `https://app.example.com`? S") opens the M2 scope dialog (bn-2to)
//! pre-filled; accepting runs `scope.add` through the registry. A dismissed
//! offer stays dismissed for that host in this project. Suggested hosts are
//! coloured apart from in-scope ones in the flow table.
//!
//! Owner: bn-11e7. Drawn from `shell/mod.rs` under its slot.
