//! Tests of the `teapot` binary (`CARGO_BIN_EXE_teapot`). One test binary, one
//! module per bone.

mod browser;
mod ca;
mod decode;
mod doctor;
mod enforce;
mod enforce_spend;
mod exit_codes;
mod flows;
mod flows_annotate;
mod flows_diff;
mod flows_import;
mod flows_values;
mod front_end;
mod intercept;
mod interop;
mod interop_lab;
mod json_schema;
mod kill;
mod leakage;
mod m2_surface;
mod m2_trial;
mod pass_gate_m2;
mod pass_hosts;
mod projects_config;
mod proxy;
mod replay;
mod requests;
mod rules;
mod scope;
mod snapshots;
mod stop;
mod tui_quit;
