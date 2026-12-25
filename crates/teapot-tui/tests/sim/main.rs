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
// M5 (notes/m5-layout.md, bn-2qw2): findings_view, jobs_view, leads_view,
// m5_path; owners in each file.
mod findings_view;
mod flow_table;
mod grid;
mod header_session;
mod help;
mod hex;
mod intercept;
mod jobs_view;
mod keymap;
mod leads_view;
mod lua_log;
mod m2_path;
mod m4_path;
mod m5_path;
mod message;
mod mouse;
mod noise;
// bn-dok4: the footer under every overlay; the mouse in the overlays.
mod overlay_keys;
// bn-2zg9: the runtime override offer.
mod one_read;
mod override_offer;
mod pass_line;
// bn-zir9: pass-through notices.
mod passthrough_notice;
mod quit;
mod request_editor;
mod scope;
mod scope_offer;
mod scope_refusal;
mod scripts_view;
// bn-oy72: the session offer.
mod session_offer;
mod sessions_view;
mod shell;
mod sitemap_view;
// bn-29ty: the five small things from the M4 exit session.
mod small_things;
mod stall;
mod support;
mod tick;
mod values;
// bn-f6h6: a command that waits never holds the rest of the TUI.
mod waiting;
mod width;

// M6 (notes/m6-layout.md): one test module per feature or suite.
mod m6_diff;
mod m6_flow_protocol;
mod m6_notes;
mod m6_refilter;
mod m6_status;
mod m6_tour;
mod m6_websocket;
