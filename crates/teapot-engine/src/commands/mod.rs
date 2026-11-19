//! Command handlers, one file per noun, registered into the `teapot-api`
//! registry. Argument and result types are in `teapot-api::commands`.
//!
//! Owner: bn-1qi (registration). Each command bone adds one registration line for
//! its noun here and nothing else.

pub mod browser;
pub mod ca;
pub mod config;
pub mod flows;
pub mod hosts;
pub mod pass;
pub mod projects;
pub mod proxy;
pub mod run;
