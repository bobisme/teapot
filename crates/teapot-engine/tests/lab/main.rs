//! Engine tests on the lab runtime (teapot-lab). One test binary, one module per
//! bone, so each bone edits only its own file.

mod allocator;
mod capture;
mod clock;
mod connect;
mod connector;
mod dispatch;
mod gate;
mod intercept;
mod obs;
mod pass_gate;
mod pass_gate_m2;
mod pass_watch;
mod passthrough;
mod pipeline;
mod proxy_behaviour;
mod relay;
mod replay;
mod rules;
mod scope_gate;
mod scope_suite;
mod setup_page;
mod stop;
mod streaming;
mod websocket;
mod window;
