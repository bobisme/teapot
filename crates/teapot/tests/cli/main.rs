//! Tests of the `teapot` binary (`CARGO_BIN_EXE_teapot`). One test binary, one
//! module per bone.

mod audit_redaction;
mod authz_compare;
mod authz_matrix;
mod browser;
mod browser_tests_guard;
mod browser_tests_verdict;
mod browser_visit;
mod ca;
mod capture_cut;
mod child_spawns;
mod fake_renderer;
mod flow_selectors;
// M5 (notes/m5-layout.md, bn-2qw2): checks, findings, findings_export,
// findings_repro, flows_minimise, flows_race, fuzz, leads, leakage_m5,
// m5_exit, m5_surface, scan; owners in each file.
mod checks;
mod crawl;
mod crawl_browser;
mod crawl_mode;
mod decode;
mod doc_examples;
mod doctor;
mod enforce;
mod enforce_spend;
mod enforce_tests_guard;
mod engine_log;
mod error_echo;
mod exit_codes;
mod findings;
mod findings_export;
mod findings_repro;
mod findings_state;
mod flows;
mod flows_annotate;
mod flows_diff;
mod flows_import;
mod flows_minimise;
mod flows_race;
mod flows_values;
mod front_end;
mod fuzz;
mod help_engine;
mod intercept;
mod interop;
mod interop_lab;
mod jobs;
mod json_schema;
mod kill;
mod leads;
mod leakage;
mod leakage_m4;
mod leakage_m5;
mod lua_eval;
mod lua_faults;
mod lua_flow_clearance;
mod m2_surface;
mod m2_trial;
mod m3_exit;
mod m3_surface;
mod m4_exit;
mod m4_outcomes;
mod m4_surface;
mod m5_containment;
mod m5_exit;
mod soak_full_guard;
// bn-nrr8: the false-positive suite on the real binary.
mod m5_false_positives;
mod m5_guide;
mod m5_surface;
mod macros;
mod macros_check;
mod macros_record;
mod macros_run;
mod macros_verify;
mod markers;
mod noise;
mod params;
mod pass_gate_m2;
mod pass_hosts;
mod port_text;
mod projects_config;
mod proxy;
mod proxy_mode;
mod relative_paths;
mod replay;
mod replay_csrf;
mod replay_macro;
mod replay_source_clearance;
mod replay_unknown_body;
mod requests;
mod requests_accounting;
mod requests_ref;
mod reverse;
mod rules;
mod scan;
mod scan_macro;
mod scan_unreachable;
mod scope;
mod scope_suggest;
mod script_commands;
mod scripts;
mod scripts_check;
mod scripts_new;
mod scripts_trust;
mod session_flag;
mod session_offer;
mod session_origin;
mod sessions;
mod sessions_capture;
mod sessions_check;
mod sitemap;
mod snapshots;
mod stop;
mod test_support;
mod trust_suite;
mod tui_quit;
mod upstream;

// M6 (notes/m6-layout.md): one test module per feature or suite.
mod leakage_m6;
mod m6_clearances;
mod m6_demo;
mod m6_doctor_target;
mod m6_exit;
mod m6_help;
mod m6_http2_interop;
mod m6_http2_protocol;
mod m6_http2_race;
mod m6_http2_replay;
mod m6_limits;
mod m6_release;
mod m6_socks;
mod m6_surface;
mod m6_tui_detach;
mod m6_upstream_backend;
mod m6_websocket;
// bn-1645: token decode.
mod m6_5_token;
// bn-2znx: token edit|sign.
mod m6_5_token_edit;
// bn-1r3d: token crack.
mod m6_5_token_crack;
// bn-1hvi: token attack.
mod m6_5_token_attack;
// bn-2r2w: token edit|sign --apply.
mod m6_5_token_apply;
mod owner_watch;

// M6.5 (notes/m6-5-layout.md): one test module per feature or suite.
// bn-35go: crawl start --from-api.
mod m6_5_api_crawl;
mod m6_5_api_import;
// bn-2u1k: api infer.
mod m6_5_api_infer;
// bn-3907: api diff.
mod m6_5_api_diff;
mod m6_5_baselines;
mod m6_5_baselines_diff;
// bn-3ba1: scan start --baseline NAME --fail-on new.
mod m6_5_ci_exit;
// bn-3nsj: CSRF refresh from history per copy, for requests send and macro replays.
mod m6_5_csrf_refresh;
// bn-3czy: engine pipe.
mod m6_5_engine_pipe;
// bn-2bvs: params discover.
mod m6_5_params_discover;
// bn-1m2s: what a params discover run records.
mod m6_5_params_discovered;
// bn-gwy8: oob serve|client.
mod oob;
// bn-bze7: oob serve --domain, --https and --dns flags.
mod oob_domain;
// bn-a4rr: oob status|mint|poll|show|export, the engine binding.
mod oob_binding;
// bn-2c0uw: templates list.
mod templates;
// bn-283t: the blind checks end to end.
mod oob_blind;
// bn-gg3q: every field of an interaction, server to store to show.
mod oob_fields;
// bn-1wcr: proxy setup.
mod m6_5_proxy_setup;
// bn-2id7: proxy qr.
mod m6_5_proxy_qr;
// bn-2zg9: upstream override list|clear.
mod m6_5_override;
// bn-23n5: the release 1.1 qualification across features.
mod m6_5_release;
// bn-1n7m: --remote over ssh.
mod fake_ssh;
mod m6_5_remote;
mod quoting;
