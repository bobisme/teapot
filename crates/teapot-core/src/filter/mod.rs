//! The filter language (plan 6.4): one language for the TUI filter bar,
//! `flows list`, intercept rules and Lua hook selection.
//!
//! Owners: bn-ely (parser), bn-3nu (predicate). bn-55p compiles the tree to SQL in
//! teapot-store.
//!
//! [`parse`] turns text into a [`Filter`]; the tree types are in [`ast`], the
//! field table in [`fields`], and errors in [`error`].

pub mod ast;
pub mod error;
pub mod eval;
pub mod fields;
pub mod glob;
pub mod lexer;
pub mod parser;

pub use ast::Filter;
pub use error::{ErrorKind, ErrorReport, ParseError};
pub use parser::parse;
