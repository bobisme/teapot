//! The filter language (plan 6.4): one language for the TUI filter bar,
//! `flows list`, intercept rules and Lua hook selection.
//!
//! Owners: bn-ely (parser), bn-3nu (predicate). bn-55p compiles the tree to SQL in
//! teapot-store.

pub mod ast;
pub mod error;
pub mod eval;
pub mod fields;
pub mod glob;
pub mod lexer;
pub mod parser;
