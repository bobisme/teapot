//! Lab tests of bn-26qc (M3, notes/m3-layout.md): the hook throughput
//! benchmark against spike 3. Every test here is `#[ignore]`d: they measure,
//! they assert nothing about time (WORKER rule 11), and they take minutes.
//!
//! Run (release, the machine as quiet as it gets; `just lua-bench` does it):
//!
//! ```sh
//! cargo test -p teapot-engine --release --test lab_scripts lua_bench -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Two measurements, both on the real asupersync runtime and the real Lua
//! threads (not the virtual network):
//!
//! - [`hook_round_trip`] is spike 3's measurement: `HookCaller::call` from
//!   one async task, one call at a time, back to back and paced at 1 ms,
//!   against a hook that does nothing. The real host, the real instruction
//!   limiter, no flow snapshot.
//! - [`proxied_requests`] is the real path: a whole engine (`engine::run`)
//!   with the user's scripts loaded by the real loader, the testbed on
//!   loopback as the origin, and `oha` sending plain-HTTP requests through
//!   the proxy (absolute-form `GET http://127.0.0.1:port/hello`). Each
//!   request goes through the pipeline with the Lua stage, a flow snapshot
//!   when a hook wants one, the hook thread, change application, the relay
//!   and the capture writer. 50 keep-alive connections for throughput and
//!   one for latency. Scenarios are interleaved round by round, so drift
//!   in the machine's load does not favour one.
//!
//! Environment: `LUA_BENCH_SECS` (seconds per `oha` run, default 6),
//! `LUA_BENCH_ROUNDS` (default 3), `LUA_BENCH_ONLY` (a scenario name to run
//! alone, or several separated by commas), `OHA` (the `oha` binary). Scratch data goes under the target
//! directory and is removed.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::sleep;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineOptions};
use teapot_engine::lua::call::{HookCaller, HookRequest};
use teapot_lua::Limits;
use teapot_lua::handoff::{HookEvent, HookOutcome, HookRef};
use teapot_lua::hook::chunk;
use teapot_lua::script::Generation;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard, not a bound.
const GUARD: Duration = Duration::from_secs(60);

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn load_average() -> String {
    // skip-guard: a measurement printed beside the result
    std::fs::read_to_string("/proc/loadavg").map_or_else(
        |_| String::new(),
        |s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
    )
}

/// CPU time this process (the engine, the origin and the Lua threads; not
/// `oha`) has used, in microseconds: `utime + stime` from `/proc/self/stat`
/// (10 ms ticks). CPU per request is far steadier than requests per second
/// on a loaded machine.
fn process_cpu_us() -> f64 {
    // skip-guard: a measurement printed beside the result
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // Fields after the command's closing parenthesis; utime and stime are
    // the 12th and 13th of them.
    let rest = stat.rsplit_once(')').map_or("", |(_, r)| r);
    let field = |n: usize| {
        rest.split_whitespace()
            .nth(n)
            .and_then(|f| f.parse::<f64>().ok())
            .unwrap_or(f64::NAN)
    };
    (field(11) + field(12)) * 10_000.0
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "an index into a short vector from a fraction"
    )]
    let index = ((sorted.len() as f64 * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[index]
}

// ---- spike 3's measurement ----------------------------------------------------

/// Spike 3's mark: the 95th percentile of a hook round trip. One task, one
/// call at a time, an empty hook, the real host with its instruction
/// limiter. Spike 3 measured 11 to 13 us back to back and 25 to 33 us
/// paced at 1 ms.
#[test]
#[ignore = "a measurement; see the module doc"]
fn hook_round_trip() {
    let calls = usize::try_from(env_u64("LUA_BENCH_CALLS", 100_000)).expect("calls");
    let paced = usize::try_from(env_u64("LUA_BENCH_PACED", 10_000)).expect("paced");
    let rounds = env_u64("LUA_BENCH_ROUNDS", 3);
    let limits = Limits::DEFAULT;
    let caller = HookCaller::start(&limits, chunk("bench", "return function(event, op) end"))
        .expect("hook thread");
    let rt = RuntimeBuilder::new()
        .worker_threads(4)
        .build()
        .expect("runtime");
    println!("hook round trip, load average at start {}", load_average());
    for round in 0..rounds {
        for (label, n, pace) in [("back to back", calls, false), ("paced 1 ms", paced, true)] {
            let times = rt.block_on(async {
                let cx = Cx::current().expect("cx");
                let mut times = Vec::with_capacity(n);
                // Warm up the thread, the caches and the allocator.
                for _ in 0..5_000 {
                    one_call(&caller, &cx).await;
                }
                for _ in 0..n {
                    if pace {
                        sleep(cx.now(), Duration::from_millis(1)).await;
                    }
                    let began = Instant::now();
                    one_call(&caller, &cx).await;
                    times.push(began.elapsed());
                }
                times
            });
            let mut sorted = times;
            sorted.sort_unstable();
            println!(
                "round {round} {label:12}: n {n}  p50 {:?}  p95 {:?}  p99 {:?}  max {:?}",
                percentile(&sorted, 0.50),
                percentile(&sorted, 0.95),
                percentile(&sorted, 0.99),
                sorted.last().copied().unwrap_or_default(),
            );
        }
    }
    println!("load average at end {}", load_average());
    caller.stop();
}

async fn one_call(caller: &HookCaller, cx: &Cx) {
    let reply = caller
        .call(
            cx,
            HookRequest {
                generation: Generation(1),
                event: HookEvent::Request,
                hooks: vec![HookRef { script: 0, hook: 0 }],
                flow: None,
            },
        )
        .await;
    assert!(
        matches!(reply.outcome, HookOutcome::Done(_)),
        "{:?}",
        reply.outcome
    );
}

// ---- the real path ---------------------------------------------------------------

/// One scenario: scripts (file name, text) and what a sanity request must
/// show, so a scenario whose hooks never ran cannot pass for a cheap one.
struct Scenario {
    name: &'static str,
    what: &'static str,
    scripts: Vec<(String, String)>,
    /// `(path, text the reply must contain, text the reply must not)`.
    expect: Option<(&'static str, &'static str)>,
}

fn script(name: &str, event: &str, filter: Option<&str>, body: &str) -> (String, String) {
    let options = filter.map_or_else(String::new, |f| format!("{{ filter = '{f}' }}, "));
    (
        format!("{name}.lua"),
        format!(
            "local t = require('teapot')\nt.on('{event}', {options}function(flow)\n{body}\nend)\n"
        ),
    )
}

fn scenarios() -> Vec<Scenario> {
    let five = |filter: Option<&'static str>, body: &'static str| {
        (1..=5)
            .map(|i| script(&format!("bench-{i}"), "request", filter, body))
            .collect::<Vec<_>>()
    };
    vec![
        Scenario {
            name: "no-script",
            what: "no scripts: the stage finds no hook and builds no snapshot",
            scripts: vec![],
            expect: None,
        },
        Scenario {
            name: "five-unmatched",
            what: "5 request hooks whose filter (host:nope.test) matches no flow",
            scripts: five(
                Some("host:nope.test"),
                "flow.request.headers:set('X-Bench', '1')",
            ),
            expect: Some(("/echo", "!x-bench")),
        },
        Scenario {
            name: "empty-1",
            what: "1 matching request hook with an empty body",
            scripts: vec![script("bench-1", "request", None, "")],
            expect: None,
        },
        Scenario {
            name: "reads-headers",
            what: "1 matching request hook reading the method, path and 3 headers",
            scripts: vec![script(
                "bench-1",
                "request",
                None,
                "local r = flow.request\nlocal _ = r.method .. r.path .. tostring(r.headers:get('host')) .. tostring(r.headers:get('user-agent')) .. tostring(r.headers:get('accept'))",
            )],
            expect: None,
        },
        Scenario {
            name: "edits-header",
            what: "1 matching request hook setting a header (an edit: the request is re-serialised)",
            scripts: vec![script(
                "bench-1",
                "request",
                None,
                "flow.request.headers:set('X-Bench', '1')",
            )],
            expect: Some(("/echo", "x-bench")),
        },
        Scenario {
            name: "edits-body",
            what: "1 matching response hook replacing the response body",
            scripts: vec![script(
                "bench-1",
                "response",
                None,
                "flow.response:set_body('replaced by the bench')",
            )],
            expect: Some(("/hello", "replaced by the bench")),
        },
        Scenario {
            name: "five-empty",
            what: "5 scripts, one matching empty request hook each",
            scripts: five(None, ""),
            expect: None,
        },
        Scenario {
            name: "five-edit",
            what: "5 scripts, each setting its own header on the request",
            scripts: (1..=5)
                .map(|i| {
                    script(
                        &format!("bench-{i}"),
                        "request",
                        None,
                        &format!("flow.request.headers:set('X-Bench-{i}', '1')"),
                    )
                })
                .collect(),
            expect: Some(("/echo", "x-bench-5")),
        },
    ]
}

/// A running engine with its scripts, an origin on loopback, and a way to
/// stop both and delete the data.
struct Rig {
    tmp: tempfile::TempDir,
    /// The control socket's directory: a short path (a socket path is at most 107 bytes).
    run: tempfile::TempDir,
    started: engine::Started,
    thread: Option<std::thread::JoinHandle<()>>,
    origin: Testbed,
    origin_addr: SocketAddr,
}

impl Rig {
    fn start(scenario: &Scenario, config: &str) -> Self {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("scratch dir");
        let root = tmp.path();
        let scripts = root.join("config/teapot/scripts");
        std::fs::create_dir_all(&scripts).expect("script dir");
        for (file, text) in &scenario.scripts {
            std::fs::write(scripts.join(file), text).expect("script");
        }
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        let run = tempfile::Builder::new()
            .prefix("lb")
            .tempdir()
            .expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            format!("[proxy]\nport = 0\nworkers = 4\n{config}\n[[scope]]\nhost = \"127.0.0.1\"\n"),
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", run.path())
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
            .with("XDG_CONFIG_HOME", root.join("config"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
            .expect("the engine ran");
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        let origin = Testbed::start().expect("testbed");
        let origin_addr = origin
            .listeners()
            .iter()
            .find(|l| !l.tls)
            .expect("a plain listener")
            .addr;
        Self {
            tmp,
            run,
            started,
            thread: Some(thread),
            origin,
            origin_addr,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.origin_addr)
    }

    /// One GET through the proxy, the whole reply as text.
    fn get(&self, path: &str) -> String {
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            GUARD,
        );
        write!(
            stream,
            "GET {} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n\r\n",
            self.url(path),
            self.origin_addr
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        String::from_utf8_lossy(&reply).to_lowercase()
    }

    /// `oha` through the proxy: `connections` keep-alive connections for
    /// `secs`.
    fn oha(&self, connections: u32, secs: u64) -> Run {
        let oha = std::env::var("OHA").unwrap_or_else(|_| "oha".to_owned());
        let cpu_before = process_cpu_us();
        let out = Command::new(oha)
            .args(["-z", &format!("{secs}s"), "-c", &connections.to_string()])
            .args(["--no-tui", "--output-format", "json", "-x"])
            .arg(format!("http://{}", self.started.listener))
            .arg(self.url("/hello"))
            .output()
            .expect("run oha");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let cpu = process_cpu_us() - cpu_before;
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("oha json");
        let micros = |key: &str| {
            json["latencyPercentiles"][key]
                .as_f64()
                .map_or(f64::NAN, |s| s * 1e6)
        };
        let ok = json["statusCodeDistribution"]["200"]
            .as_f64()
            .unwrap_or(0.0);
        let all: f64 = json["statusCodeDistribution"].as_object().map_or(0.0, |m| {
            m.values().filter_map(serde_json::Value::as_f64).sum()
        });
        assert!(
            (all - ok).abs() < 0.5 && ok > 0.0,
            "not every reply was a 200: {}",
            json["statusCodeDistribution"]
        );
        assert!(
            json["summary"]["successRate"].as_f64() == Some(1.0),
            "oha saw errors: {}",
            json["errorDistribution"]
        );
        Run {
            rps: json["summary"]["requestsPerSec"]
                .as_f64()
                .unwrap_or(f64::NAN),
            p50: micros("p50"),
            p95: micros("p95"),
            p99: micros("p99"),
            cpu_us: cpu / all,
        }
    }

    fn stop(mut self) {
        self.started.shutdown.request();
        if let Some(thread) = self.thread.take() {
            thread.join().expect("engine thread");
        }
        self.origin.shutdown();
        let _ = std::fs::remove_dir_all(self.tmp.path());
        let _ = std::fs::remove_dir_all(self.run.path());
    }
}

#[derive(Clone, Copy, Debug)]
struct Run {
    rps: f64,
    p50: f64,
    p95: f64,
    p99: f64,
    /// Process CPU per request, in microseconds.
    cpu_us: f64,
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    let n = v.len();
    if n == 0 {
        f64::NAN
    } else if n % 2 == 1 {
        v[n / 2]
    } else {
        f64::midpoint(v[n / 2 - 1], v[n / 2])
    }
}

fn spread(v: &[f64]) -> f64 {
    let lo = v.iter().copied().fold(f64::INFINITY, f64::min);
    let hi = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (hi - lo) / median(v.to_vec()) * 100.0
}

/// The summary table: medians and bests over the rounds.
fn print_summary(rounds: u64, all: &[Scenario], results: &[(Vec<Run>, Vec<Run>)]) {
    println!(
        "\nover {rounds} rounds. median and best (the least disturbed round: highest req/s, lowest latency)\n\
         spread = (max-min)/median of req/s between rounds"
    );
    println!(
        "{:15} {:>7} {:>7} {:>8} {:>7} {:>7} | {:>6} {:>6} {:>6} {:>6} {:>7} {:>7} | {:>7} {:>7}  what",
        "scenario",
        "med r/s",
        "vs none",
        "best r/s",
        "vs none",
        "spread",
        "p50",
        "p95",
        "b.p50",
        "b.p95",
        "med add",
        "best add",
        "cpu us",
        "vs none"
    );
    let base = results.iter().zip(all).find(|(_, s)| s.name == "no-script");
    let best_rps = |r: &[Run]| r.iter().map(|x| x.rps).fold(f64::NEG_INFINITY, f64::max);
    let low = |r: &[Run], f: fn(&Run) -> f64| r.iter().map(f).fold(f64::INFINITY, f64::min);
    let base_med = base.map(|(r, _)| median(r.0.iter().map(|x| x.rps).collect()));
    let base_best = base.map(|(r, _)| best_rps(&r.0));
    let base_p95 = base.map(|(r, _)| median(r.1.iter().map(|x| x.p95).collect()));
    let base_best_p95 = base.map(|(r, _)| low(&r.1, |x| x.p95));
    let base_cpu = base.map(|(r, _)| median(r.0.iter().map(|x| x.cpu_us).collect()));
    let pct = |v: f64, b: Option<f64>| b.map_or(f64::NAN, |b| (v - b) / b * 100.0);
    for ((tp, lat), s) in results.iter().zip(all) {
        let rps_v: Vec<f64> = tp.iter().map(|x| x.rps).collect();
        let (rps, best) = (median(rps_v.clone()), best_rps(tp));
        let p95 = median(lat.iter().map(|x| x.p95).collect());
        let bp95 = low(lat, |x| x.p95);
        let cpu = median(tp.iter().map(|x| x.cpu_us).collect());
        println!(
            "{:15} {:>7.0} {:>6.1}% {:>8.0} {:>6.1}% {:>6.0}% | {:>6.0} {:>6.0} {:>6.0} {:>6.0} {:>+7.0} {:>+7.0} | {:>7.1} {:>6.1}%  {}",
            s.name,
            rps,
            pct(rps, base_med),
            best,
            pct(best, base_best),
            spread(&rps_v),
            median(lat.iter().map(|x| x.p50).collect()),
            p95,
            low(lat, |x| x.p50),
            bp95,
            base_p95.map_or(f64::NAN, |b| p95 - b),
            base_best_p95.map_or(f64::NAN, |b| bp95 - b),
            cpu,
            pct(cpu, base_cpu),
            s.what
        );
    }
}

/// The hook scenarios through a whole engine. Prints, per scenario, the
/// requests per second at 50 connections, and the latency percentiles at one
/// connection (the added latency is the difference to `no-script`), as
/// medians over the rounds with the spread between rounds.
#[test]
#[ignore = "a measurement; see the module doc"]
fn proxied_requests() {
    let secs = env_u64("LUA_BENCH_SECS", 6);
    let rounds = env_u64("LUA_BENCH_ROUNDS", 3);
    let only = std::env::var("LUA_BENCH_ONLY").ok();
    let config = std::env::var("LUA_BENCH_CONFIG").unwrap_or_default();
    let all: Vec<Scenario> = scenarios()
        .into_iter()
        // bn-2476: a comma-separated list runs those scenarios only.
        .filter(|s| {
            only.as_deref()
                .is_none_or(|o| o.split(',').any(|o| o.trim() == s.name))
        })
        .collect();
    println!(
        "proxied requests: {secs} s per run, {rounds} rounds, load average at start {}",
        load_average()
    );
    let mut results: Vec<(Vec<Run>, Vec<Run>)> = all.iter().map(|_| (vec![], vec![])).collect();
    for round in 0..rounds {
        // Rotate the order each round so no scenario always runs first.
        let len = all.len();
        for step in 0..len {
            let i = (step + usize::try_from(round).expect("round")) % len;
            let scenario = &all[i];
            let rig = Rig::start(scenario, &config);
            if let Some((path, needle)) = scenario.expect {
                let reply = rig.get(path);
                match needle.strip_prefix('!') {
                    Some(absent) => assert!(
                        !reply.contains(absent),
                        "{}: the hook ran on a request it should not match:\n{reply}",
                        scenario.name
                    ),
                    None => assert!(
                        reply.contains(needle),
                        "{}: the hook did not run:\n{reply}",
                        scenario.name
                    ),
                }
            }
            // Warm up (connections, caches, the writer's first batches).
            let _ = rig.oha(50, 1);
            let load = load_average();
            let throughput = rig.oha(50, secs);
            let latency = rig.oha(1, secs);
            println!(
                "  round {round} {:16} {:>8.0} req/s {:>5.1} cpu-us/req (c=50)   c=1 p50 {:>6.0} us p95 {:>6.0} us p99 {:>6.0} us   load {load}",
                scenario.name,
                throughput.rps,
                throughput.cpu_us,
                latency.p50,
                latency.p95,
                latency.p99
            );
            results[i].0.push(throughput);
            results[i].1.push(latency);
            rig.stop();
        }
    }
    print_summary(rounds, &all, &results);
    println!(
        "(latency columns: microseconds at one connection; p99 is in the per-round lines only)"
    );
    println!("load average at end {}", load_average());
    // Nothing is left behind: the scratch directories are removed per run.
    assert!(
        Path::new(env!("CARGO_TARGET_TMPDIR")).exists(),
        "target tmp dir"
    );
}
