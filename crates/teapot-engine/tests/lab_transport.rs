//! Later engine lab suites, including milestones, pass gates, and proxy
//! transport. The clearance suites share the `session_stage` fixture.

// bn-gg6g: no request a Lua hook sees carries clearance identity.
#[path = "lab/lua_clearance.rs"]
mod lua_clearance;
#[path = "lab/m5_containment.rs"]
mod m5_containment;
#[path = "lab/m5_false_positives.rs"]
mod m5_false_positives;
// bn-1r35 (M6.5): `api import URL` and `--graphql` against loopback fixtures.
#[path = "lab/m6_5_api_url.rs"]
mod m6_5_api_url;
// bn-2zg9: the runtime override recovery (challenge, refusal, clear, native).
#[cfg(feature = "impersonate")]
#[path = "lab/m6_5_override.rs"]
mod m6_5_override;
// bn-zpj2: a crawl after a challenge switch: what it refuses and says.
#[cfg(feature = "impersonate")]
#[path = "lab/m6_5_crawl_refusals.rs"]
mod m6_5_crawl_refusals;
// bn-1wcr (M6.5): the setup listener of `proxy setup`.
#[path = "lab/m6_5_setup.rs"]
mod m6_5_setup;
#[path = "lab/m6_backend.rs"]
mod m6_backend;
#[path = "lab/m6_challenge_switch.rs"]
mod m6_challenge_switch;
#[path = "lab/m6_clearance.rs"]
mod m6_clearance;
#[path = "lab/m6_clearance_alpn.rs"]
mod m6_clearance_alpn;
#[path = "lab/m6_clearance_capture.rs"]
mod m6_clearance_capture;
#[path = "lab/m6_clearance_containment.rs"]
mod m6_clearance_containment;
#[path = "lab/m6_clearance_jobs.rs"]
mod m6_clearance_jobs;
// bn-14ag: a count stop mid-solve does not stop the solve browser.
#[path = "lab/m6_clearance_solve_stop.rs"]
mod m6_clearance_solve_stop;
#[path = "lab/m6_demo_containment.rs"]
mod m6_demo_containment;
#[path = "lab/m6_impersonate.rs"]
mod m6_impersonate;
#[path = "lab/m6_race_containment.rs"]
mod m6_race_containment;
#[path = "lab/m6_socks.rs"]
mod m6_socks;
#[path = "lab/m6_socks_containment.rs"]
mod m6_socks_containment;
#[path = "lab/m6_ws_inject.rs"]
mod m6_ws_inject;
// bn-1x3zm: the impersonate backend sends request bodies.
#[cfg(feature = "impersonate")]
#[path = "lab/m7_impersonate_bodies.rs"]
mod m7_impersonate_bodies;
// bn-2xtfq: the impersonate backend negotiates HTTP/2 with the profile's ALPN.
#[path = "lab/m7_impersonate_h2.rs"]
mod m7_impersonate_h2;
// bn-8og9q: the impersonate backend runs requests at once, per host, queued.
#[path = "lab/m7_impersonate_concurrency.rs"]
mod m7_impersonate_concurrency;
// bn-20hlw: one event that ends several requests never starts one of them.
#[cfg(feature = "impersonate")]
#[path = "lab/m7_impersonate_cut_together.rs"]
mod m7_impersonate_cut_together;
// bn-16w2u: a backend refusal on a job's listener says why.
#[cfg(feature = "impersonate")]
#[path = "lab/m7_impersonate_job_refusals.rs"]
mod m7_impersonate_job_refusals;
// bn-1wv04: a request that waits for its turn is not sent out of scope.
#[cfg(feature = "impersonate")]
#[path = "lab/m7_impersonate_scope_change.rs"]
mod m7_impersonate_scope_change;
// bn-1n7ys: the same for the engine's shutdown and the Lua check state.
#[cfg(feature = "impersonate")]
#[path = "lab/m7_impersonate_shutdown.rs"]
mod m7_impersonate_shutdown;
// bn-do73m: the same for a listener that ends while the engine runs.
#[cfg(feature = "impersonate")]
#[path = "lab/m7_impersonate_listener_close.rs"]
mod m7_impersonate_listener_close;
// bn-2qgic: the containment suite for bodies, HTTP/2 and queued requests.
#[cfg(feature = "impersonate")]
#[path = "lab/m7_impersonate_containment.rs"]
mod m7_impersonate_containment;
// bn-10k0i: the impersonate backend streams response bodies under the
// native idle timeout and body limits, with no whole-exchange cap.
#[path = "lab/m7_impersonate_streaming.rs"]
mod m7_impersonate_streaming;
// bn-26unk: the impersonate backend's turn, connect and response head each
// have the limit they have on native.
#[path = "lab/m7_impersonate_phases.rs"]
mod m7_impersonate_phases;
// bn-ykgl9: a client may take its time over a body the impersonate backend
// holds, as on native.
#[path = "lab/m7_impersonate_slow_upload.rs"]
mod m7_impersonate_slow_upload;
// bn-11lrl: a CORS preflight and the request after it reach the server as
// the client sent them.
#[path = "lab/backend_refusals.rs"]
mod backend_refusals;
#[path = "lab/m7_impersonate_preflight.rs"]
mod m7_impersonate_preflight;
#[path = "lab/macros_run.rs"]
mod macros_run;
#[path = "lab/minimise.rs"]
mod minimise;
#[path = "lab/modes_reverse.rs"]
mod modes_reverse;
#[path = "lab/noise.rs"]
mod noise;
#[path = "lab/obs.rs"]
mod obs;
#[path = "lab/pass_gate.rs"]
mod pass_gate;
#[path = "lab/pass_gate_m2.rs"]
mod pass_gate_m2;
#[path = "lab/passive_checks.rs"]
mod passive_checks;
#[path = "lab/passive_cookie_scope.rs"]
mod passive_cookie_scope;
// bn-3k31k: flows the runner looks at before they end.
#[path = "lab/passive_disclosure.rs"]
mod passive_disclosure;
#[path = "lab/passive_pack.rs"]
mod passive_pack;
#[path = "lab/passive_tokens.rs"]
mod passive_tokens;
#[path = "lab/passive_waiting.rs"]
mod passive_waiting;
#[path = "lab/passthrough.rs"]
mod passthrough;
#[path = "lab/pipeline.rs"]
mod pipeline;
#[path = "lab/proxy_behaviour.rs"]
mod proxy_behaviour;
#[path = "lab/relay.rs"]
mod relay;
#[path = "lab/replay.rs"]
mod replay;
#[path = "lab/rules.rs"]
mod rules;
#[path = "lab/scope_gate.rs"]
mod scope_gate;
#[path = "lab/scope_seam.rs"]
mod scope_seam;
#[path = "lab/scope_suggest.rs"]
mod scope_suggest;
#[path = "lab/scope_suite.rs"]
mod scope_suite;
#[path = "lab/script_host.rs"]
mod script_host;
#[path = "lab/session_stage.rs"]
mod session_stage;
#[path = "lab/setup_page.rs"]
mod setup_page;
#[path = "lab/stop.rs"]
mod stop;
#[path = "lab/store_fixture.rs"]
mod store_fixture;
#[path = "lab/streaming.rs"]
mod streaming;
#[path = "lab/upstream_proxy.rs"]
mod upstream_proxy;
#[path = "lab/websocket.rs"]
mod websocket;
#[path = "lab/window.rs"]
mod window;
