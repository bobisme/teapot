//! TUI simulator and snapshot tests (`ProgramSimulator`, `ftui-harness`).
//!
//! One test binary, one module per bone, so each bone edits only its own file
//! (notes/m2-layout.md). Snapshots go under `tests/snapshots/`.

mod attach;
mod backend;
mod bridge;
mod command;
mod coverage;
mod diff;
mod filter;
mod flow_table;
mod grid;
mod header_session;
mod help;
mod hex;
mod intercept;
mod keymap;
mod lua_log;
mod m2_path;
mod m4_path;
mod message;
mod mouse;
mod noise;
mod pass_line;
mod quit;
mod request_editor;
mod scope;
mod scope_offer;
mod scripts_view;
mod sessions_view;
mod shell;
mod sitemap_view;
mod stall;
mod support;
mod tick;
mod values;
