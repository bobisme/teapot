//! Engine tests on the lab runtime (teapot-lab). One test binary, one module per
//! bone, so each bone edits only its own file.

// bn-1455: the bundled exposed-files check through a real scan.
mod active_exposed;
// bn-j2ux: the bundled open-redirect and CRLF header checks through a real scan.
mod active_redirect;
// bn-1stm: the bundled timing-only command-injection check through a real scan.
mod active_oscmd;
// bn-1yet: the bundled reflected-XSS check through a real scan.
mod active_xss;
// bn-3bdi: the bundled in-band XXE check through a real scan.
mod active_xxe;
// bn-3vn4: the bundled host-header and CORS checks through a real scan.
mod active_host_cors;
// bn-3v0p: the bundled SQL-injection checks through real scans.
mod active_sqli;
// bn-4xv0: the bundled SSTI arithmetic check through a real scan.
mod active_ssti;
// bn-3s39: the bundled path-traversal check through a real scan.
mod active_path_traversal;
mod allocator;
mod authz_compare;
mod capture;
mod challenge;
// M5 (notes/m5-layout.md, bn-2qw2): check_ctx, findings_recorder, fuzz,
// leads, m5_containment, m5_false_positives, minimise, passive_checks, race,
// scan, scan_probe, scan_timing; owners in each file.
mod check_ctx;
mod clock;
mod connect;
mod connector;
mod crawl_browser;
mod crawl_driver;
mod crawl_explore;
mod crawl_http;
mod csrf;
mod discovery;
mod dispatch;
mod findings_recorder;
mod fuzz;
mod gate;
// bn-rf42: a pass and ledger written under hallpass df90119 still read the same.
mod hallpass_disk;
mod intercept;
mod job_lanes;
mod job_listener;
mod jobs;
mod lead_rules;
mod leads;
mod logged_out;
mod lua_bench;
mod lua_challenge;
mod lua_cmd;
mod lua_commands;
mod lua_edit;
mod lua_faults;
mod lua_faults_more;
mod lua_flows;
mod lua_headers;
mod lua_health;
mod lua_hooks;
mod lua_host;
mod lua_http;
mod lua_load;
mod lua_runner;
mod lua_sessions;
mod lua_stage;
mod lua_store;
mod lua_trust;
mod m4_jobs;
mod m4_outcomes;
mod m5_containment;
mod m5_false_positives;
mod macros_run;
mod minimise;
mod modes_reverse;
mod noise;
mod obs;
mod pass_gate;
mod pass_gate_m2;
mod pass_watch;
mod passive_checks;
mod passive_disclosure;
mod passive_pack;
mod passive_tokens;
mod passthrough;
mod pipeline;
mod proxy_behaviour;
mod race;
mod relay;
mod replay;
mod rules;
mod scan;
mod scan_probe;
mod scan_timing;
mod scope_gate;
mod scope_suggest;
mod scope_suite;
mod session_retry;
mod session_stage;
mod setup_page;
mod stop;
mod streaming;
mod testbed_spa;
mod upstream_proxy;
mod websocket;
mod window;

// M6 (notes/m6-layout.md): one test module per feature or suite.
mod h2_client;
mod h2_driver;
mod h2_race;
mod h2_replay;
mod h2_translation;
mod h2_upstream;
mod m6_backend;
mod m6_challenge_switch;
mod m6_clearance;
mod m6_clearance_capture;
mod m6_clearance_containment;
mod m6_clearance_jobs;
mod m6_containment;
mod m6_demo_containment;
mod m6_impersonate;
mod m6_race_containment;
mod m6_socks;
mod m6_socks_containment;
mod m6_ws_inject;
mod m6_ws_intercept;
