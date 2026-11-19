//! Spike 3: two Lua states (hook and check) bridged to asupersync.
//! Throwaway measurement code; see RESULTS.md.

pub mod check;
pub mod hook;

use asupersync::runtime::{Runtime, RuntimeBuilder};

/// The hook script used by the benchmark: a small edit of the flow.
pub const HOOK_SCRIPT: &str = r#"
local t = require("teapot")
t.on("request", function(flow)
  if flow.method == "POST" then
    flow.headers[#flow.headers + 1] = { "X-Debug", "1" }
  end
end)
"#;

/// The check script used by the benchmark: one simulated request per run.
pub const CHECK_SCRIPT: &str = r#"
local t = require("teapot")
t.check.active{
  id = "probe",
  run = function(job)
    local r = t.http.send{ url = "https://example.test/probe?job=" .. tostring(job) }
    return r.status
  end,
}
t.check.active{
  id = "two-step",
  run = function(job)
    local a = t.http.send{ url = "https://example.test/a" }
    local b = t.http.send{ url = "https://example.test/b" }
    return a.status + b.status
  end,
}
"#;

/// Builds the multi-thread runtime the spike uses.
///
/// # Panics
/// Panics if the runtime cannot be built.
#[must_use]
pub fn runtime(workers: usize) -> Runtime {
    RuntimeBuilder::new()
        .worker_threads(workers)
        .build()
        .expect("build asupersync runtime")
}
