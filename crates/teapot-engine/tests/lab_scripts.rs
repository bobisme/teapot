//! Bundled checks, Lua, and job workflows on the engine lab runtime. This
//! target keeps the earlier suites together with their shared fixtures.

// The nested scan futures can exceed the default depth of the Send check.
#![recursion_limit = "256"]

// bn-1455: the bundled exposed-files check through a real scan.
#[path = "lab/active_exposed.rs"]
mod active_exposed;
// bn-3vn4: the bundled host-header and CORS checks through a real scan.
#[path = "lab/active_host_cors.rs"]
mod active_host_cors;
// bn-1stm: the bundled timing-only command-injection check through a real scan.
#[path = "lab/active_oscmd.rs"]
mod active_oscmd;
// bn-3s39: the bundled path-traversal check through a real scan.
#[path = "lab/active_path_traversal.rs"]
mod active_path_traversal;
// bn-j2ux: the bundled open-redirect and CRLF header checks through a real scan.
#[path = "lab/active_redirect.rs"]
mod active_redirect;
// bn-3v0p: the bundled SQL-injection checks through real scans.
#[path = "lab/active_sqli.rs"]
mod active_sqli;
// bn-4xv0: the bundled SSTI arithmetic check through a real scan.
#[path = "lab/active_ssti.rs"]
mod active_ssti;
// bn-3bhm: the bundled second-order checks through real scans.
#[path = "lab/active_stored.rs"]
mod active_stored;
// bn-1yet: the bundled reflected-XSS check through a real scan.
#[path = "lab/active_xss.rs"]
mod active_xss;
// bn-3bdi: the bundled in-band XXE check through a real scan.
#[path = "lab/active_xxe.rs"]
mod active_xxe;
// bn-35jk: the fixtures for the third-party validation gaps G5 to G8.
#[path = "lab/allocator.rs"]
mod allocator;
#[path = "lab/authz_compare.rs"]
mod authz_compare;
// bn-3a3c: the sandbox gate with a real Chromium (ignored).
#[path = "lab/browser_gate.rs"]
mod browser_gate;
#[path = "lab/capture.rs"]
mod capture;
#[path = "lab/challenge.rs"]
mod challenge;
#[path = "lab/check_ctx.rs"]
mod check_ctx;
#[path = "lab/clock.rs"]
mod clock;
#[path = "lab/connect.rs"]
mod connect;
#[path = "lab/connector.rs"]
mod connector;
#[path = "lab/crawl_browser.rs"]
mod crawl_browser;
#[path = "lab/crawl_driver.rs"]
mod crawl_driver;
#[path = "lab/crawl_explore.rs"]
mod crawl_explore;
#[path = "lab/crawl_http.rs"]
mod crawl_http;
#[path = "lab/csrf.rs"]
mod csrf;
#[path = "lab/discovery.rs"]
mod discovery;
#[path = "lab/dispatch.rs"]
mod dispatch;
#[path = "lab/findings_recorder.rs"]
mod findings_recorder;
#[path = "lab/fuzz.rs"]
mod fuzz;
#[path = "lab/gate.rs"]
mod gate;
#[path = "lab/h2_client.rs"]
mod h2_client;
#[path = "lab/h2_driver.rs"]
mod h2_driver;
#[path = "lab/h2_gate_lanes.rs"]
mod h2_gate_lanes;
// bn-2f35r: the memory bound of an upstream connection, with two clients.
#[path = "lab/h2_memory.rs"]
mod h2_memory;
#[path = "lab/h2_race.rs"]
mod h2_race;
#[path = "lab/h2_relay_open.rs"]
mod h2_relay_open;
#[path = "lab/h2_replay.rs"]
mod h2_replay;
// bn-1wv04: a request that waits on a shared connection is not sent out of scope.
#[path = "lab/h2_scope_change.rs"]
mod h2_scope_change;
// bn-2qgic: the same for a relayed request a rule redirects and a job's.
#[path = "lab/h2_scope_relay.rs"]
mod h2_scope_relay;
// bn-1wv04: scope changes against many starting requests, on real threads.
#[path = "lab/h2_translation.rs"]
mod h2_translation;
#[path = "lab/h2_upstream.rs"]
mod h2_upstream;
#[path = "lab/reality_gaps.rs"]
mod reality_gaps;
#[path = "lab/scope_contention.rs"]
mod scope_contention;
#[path = "lab/scope_seam.rs"]
mod scope_seam;
// bn-rf42: a pass and ledger written under hallpass df90119 still read the same.
#[path = "lab/hallpass_disk.rs"]
mod hallpass_disk;
#[path = "lab/intercept.rs"]
mod intercept;
#[path = "lab/job_lanes.rs"]
mod job_lanes;
#[path = "lab/job_listener.rs"]
mod job_listener;
#[path = "lab/jobs.rs"]
mod jobs;
#[path = "lab/lead_rules.rs"]
mod lead_rules;
#[path = "lab/leads.rs"]
mod leads;
#[path = "lab/logged_out.rs"]
mod logged_out;
#[path = "lab/lua_bench.rs"]
mod lua_bench;
#[path = "lab/lua_challenge.rs"]
mod lua_challenge;
#[path = "lab/lua_cmd.rs"]
mod lua_cmd;
#[path = "lab/lua_commands.rs"]
mod lua_commands;
#[path = "lab/lua_edit.rs"]
mod lua_edit;
#[path = "lab/lua_faults.rs"]
mod lua_faults;
#[path = "lab/lua_faults_more.rs"]
mod lua_faults_more;
#[path = "lab/lua_flows.rs"]
mod lua_flows;
#[path = "lab/lua_headers.rs"]
mod lua_headers;
#[path = "lab/lua_health.rs"]
mod lua_health;
#[path = "lab/lua_hooks.rs"]
mod lua_hooks;
#[path = "lab/lua_host.rs"]
mod lua_host;
#[path = "lab/lua_http.rs"]
mod lua_http;
#[path = "lab/lua_load.rs"]
mod lua_load;
#[path = "lab/lua_runner.rs"]
mod lua_runner;
#[path = "lab/lua_sessions.rs"]
mod lua_sessions;
#[path = "lab/lua_stage.rs"]
mod lua_stage;
#[path = "lab/lua_store.rs"]
mod lua_store;
#[path = "lab/lua_trust.rs"]
mod lua_trust;
#[path = "lab/m4_jobs.rs"]
mod m4_jobs;
#[path = "lab/m4_outcomes.rs"]
mod m4_outcomes;
#[path = "lab/script_host.rs"]
mod script_host;
// bn-35go (notes/m6-5-layout.md): crawl start --from-api.
#[path = "lab/m6_5_api_crawl.rs"]
mod m6_5_api_crawl;
// bn-2bvs (notes/m6-5-layout.md): the params discover job.
#[path = "lab/m6_5_params_discover.rs"]
mod m6_5_params_discover;
// bn-1hvi (notes/m6-5-layout.md): the token attack job.
#[path = "lab/m6_5_token_attack.rs"]
mod m6_5_token_attack;
#[path = "lab/m6_ws_intercept.rs"]
mod m6_ws_intercept;
#[path = "lab/pass_watch.rs"]
mod pass_watch;
#[path = "lab/race.rs"]
mod race;
#[path = "lab/scan.rs"]
mod scan;
#[path = "lab/scan_probe.rs"]
mod scan_probe;
// bn-1b46: scan's overlap regressions share the timing peer and visit log.
#[path = "lab/scan_timing.rs"]
mod scan_timing;
#[path = "lab/session_retry.rs"]
mod session_retry;
#[path = "lab/store_fixture.rs"]
mod store_fixture;
#[path = "lab/testbed_spa.rs"]
mod testbed_spa;
// bn-3mmjy: the signatures accepted from a site, and those refused.
#[path = "lab/upstream_signatures.rs"]
mod upstream_signatures;
