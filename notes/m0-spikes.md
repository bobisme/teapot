# M0: spike results and the go/no-go

Milestone 0 of `notes/plan.md` (section 11). Recorded 2026-11-19. Each spike's full evidence is in its own `RESULTS.md`; this file gives the question, the marks, the numbers, the decision and what follows, and points to the plan sections that changed.

**Machine, for every measurement below.** AMD Ryzen Threadripper 9970X (32 cores, 64 threads, `powersave` governor), 125 GiB RAM, Linux 7.2.8-arch1-2 (Arch), rustc 1.100.0 stable pinned by `rust-toolchain.toml`, no nightly and no `RUSTC_BOOTSTRAP`. The desktop session ran on the same machine during the runs. Load generators ran on the same machine as what they measured.

## Summary

| Spike | Subject | Verdict | Headline number |
|---|---|---|---|
| 1 | TLS interception on asupersync 0.6.2 | GO, 3 of 3 marks | 131,611 req/s keep-alive, 12,837 req/s new connection per request; mitmdump 1,628 and 284 |
| 2 | frankentui 0.7.0 widgets and engine bridge | GO, 3 of 3 marks | p95 key-to-paint 0.59 ms at 5,000 events/s (budget 50 ms); 3.7 % of one core |
| 3 | Two Lua states, yielding checks | GO, 4 of 4 marks | p95 hook round trip 11 to 13 µs back to back, 25 to 33 µs paced (budget 200 µs) |
| 4 | Proxy path on the lab runtime | GO, 2 of 2 marks | 0 same-seed mismatches in 100 seeds; 200 runs in 0.45 s |
| 5 | Proxy and Chromium under playpen | GO, 5 of 5 marks | 0 drops in a 90 s headless run; Chromium sandbox on |
| hallpass | `names` field at `df90119` | GO | 10 tests pass in `spikes/hallpass-pin` |
| Skeleton | Workspace, CI, licence and notices | Done | 18 crates carry the rider; workspace cold build about 1 min 34 s |

No mark was missed, so no fallback was triggered. Both libraries stay: asupersync `=0.6.2` and frankentui `=0.7.0`.

## Spike 1: TLS interception on asupersync

Evidence: `spikes/s1/RESULTS.md`. Bone bn-1qr.

**Question.** Can asupersync on stable carry the whole interception path (CONNECT, leaf mint, TLS both sides, relay) fast enough and without leaks?

**Method.** A throwaway proxy (`spikes/s1`) with a custom `ResolvesServerCert` and keep-alive HTTP/1.1, against a threaded rustls origin that uses no async runtime. `oha` sent 10,000 requests at 50 connections, keep-alive and one new connection per request, with the leaf cache on and off; the same through `mitmdump 12.2.1`. Leaks were read from our counters, `/proc/self/fd`, asupersync's task inspector and VmRSS.

| Mark (set in advance) | Measured | Result |
|---|---|---|
| Real reactor active, not the timer fallback | `io_reactor_capability_snapshot().backend()` = `epoll`; `unavailable` when the platform reactor is switched off, so the check tells the cases apart | PASS |
| At least 1,000 req/s and no slower than mitmdump | 131,611 req/s keep-alive, 12,837 req/s new connection (cache on); 123,218 and 11,575 with a mint per handshake; 1 worker: 62,145 and 4,100. mitmdump: 1,628 and 284 | PASS |
| Nothing left after 10,000 requests | After 21,000 requests and 10,600 connections: 10 fds, 0 clients, 0 upstreams, 3 tasks, the same as the baseline | PASS |

Other numbers: leaf mint about 44 µs; peak RSS 17.6 MiB at c=50 against 263 MiB for mitmdump; cold release build 113 s wall with one rustc process at 11.5 GB; stripped binary 6.3 MiB. Region cancel of 50 parked connections reached quiescence in 1 ms.

**Decision.** GO for asupersync `=0.6.2`.

**Limits.**
- The test origin was bound to `[::]:19443`, every interface, by mistake, for every run in the tables: the main and final benchmark runs, the 1-worker run, the no-reactor run, the reactor latency check, the cancellation tests and the c=500 run. The origin and `bench.sh` were then changed to bind loopback only. One confirming run with that binding gave 145,378 and 14,370 req/s with the same clean leak check. The earlier runs were not repeated. The proxy and mitmdump always listened on 127.0.0.1.
- Load generator, proxy and origin shared the machine. Chunked bodies, `100-continue`, upgrades, plain-HTTP proxying, pooling across clients and ALPN other than `http/1.1` were not built.
- At c=500 the std listen backlog of 128 overflowed: 100 % OK but p99 1,056 ms.
- Per-connection regions were not measured; one `ChildRegion` for all connections was.
- Idle CPU of the quiet proxy was 0. CPU under light, bursty load was not measured (see spike 3).

**Consequences.** Plan 1.1 and 15 (no tokio in the build graph), 5.3 and 5.4 (worker count, backlog, client watch, `Interrupted`, `UnexpectedEof`), 6.3 (per-connection server config, leftover bytes, own client config, mint cost), 10.3 (`doctor` reactor check), 12 (build memory in CI), 15.

## Spike 2: frankentui 0.7.0

Evidence: `spikes/s2/RESULTS.md`. Bone bn-1lr.

**Question.** Does the full frankentui `=0.7.0` runtime, with the plan's one-outstanding-Dirty bridge, keep up with 5,000 events a second on stable, and is the widget inventory of 10.2 there?

**Method.** A 100,000-row list following the tail, fed by a paced producer through a bounded queue and a store writer. A pty harness sent keys and timed each one to the end of the complete DEC 2026 frame that shows it, parsed by `vt100`. CPU and RSS from `/proc` once a second. Stalls of 10 s: UI thread blocked, pty not read, store writer stopped. Inventory checked by use in 23 tests.

| Mark (set in advance) | Measured | Result |
|---|---|---|
| p95 key-to-paint ≤ 50 ms at 5,000 events/s for ≥ 30 s | 0.59 ms cursor keys; 2.29 ms when each key refilters 100k rows; 1.16 ms at 320x90 | PASS |
| TUI process ≤ 15 % of one core | 3.7 % (filter keys 4.5 %, 320x90 4.4 %) | PASS |
| RSS flat while the UI and the store consumer are stalled | 14,864 KiB before, during and after the UI and pty stalls; 14,832 to 14,836 KiB for the writer stall | PASS |

Contrast runs: one message per event grew memory by about 236 KiB/s during a UI stall, because the 0.7.0 subscription channel is unbounded. With no input, engine-to-paint was ≤ 33.1 ms with a 33 ms tick and ≤ 100.2 ms with none. A 33 ms tick costs about 2.9 % of one core when nothing changes.

**Decision.** GO for frankentui `=0.7.0`. The seal approach (option B in plan 1.2) stays the fallback and was not built.

**Limits.** No real terminal emulator's draw time. No slower hardware. No mouse input through the pty. `Cmd::task` wake behaviour was read from the code, not measured. The seal approach was not built.

**Consequences.** Plan 1.2 (option B row), 5.3 (use the `ftui-*` crates with `ftui-runtime/native-backend`, not the facade), 10 intro, 10.2 (hit testing moves to "to build", crates and features, contiguous slice, `RefCell` state), 10.3 (unbounded channel, no wake, ack before read, tick rule, synchronized output in multiplexers), 11 M2, 12, 15.

## Spike 3: two Lua states

Evidence: `spikes/s3/RESULTS.md`. Bone bn-35w.

**Question.** Does the section 8 design (a hook state on its own thread, a check state whose coroutines yield while asupersync does the I/O) give fast hooks that waiting checks do not slow down?

**Method.** mlua 0.12.2 (`lua54`, `vendored`) on two std threads. Hook calls from one asupersync task through a bounded std queue and an asupersync `oneshot`, with an instruction hook installed and a 100 ms deadline. The check state ran 50 checks, each waiting on a simulated 2 s response, relaunched as they finished. At least 100,000 calls per run, three idle and three loaded rounds, plus paced runs at 1 ms. Two full runs.

| Mark (set in advance) | Measured | Result |
|---|---|---|
| p95 hook round trip ≤ 200 µs | 11.1 to 13.4 µs back to back; 25 to 33 µs paced | PASS |
| No measurable hook delay from 50 waiting checks | loaded minus idle p95: −0.5 µs and +0.7 µs, against a noise floor of 2.0 and 1.5 µs | PASS |
| Cancel drops coroutines; late completions ignored | 10 cycles; 500 late completions ignored; 0 coroutines after GC; heap within 16 KiB | PASS |
| A hook that tries a network call gets an error, not a block | `t.http.send` and `t.cmd` raise at once, catchable with `pcall` | PASS |

Tails of 0.1 to 1.7 ms appeared idle and loaded alike: scheduling noise on a desktop.

**Decision.** GO for mlua 0.12 with two states and yielding check coroutines.

**Limits.** No socket I/O: check I/O was a timer. The check state's per-resume instruction limit was not tested. Check I/O tasks were spawned into the root region on purpose, so cancel did not stop them. asupersync workers spin, then `sched_yield`, then park (about 10 M `sched_yield` calls in a 47 s busy run); CPU under light load was not measured.

**Consequences.** Plan 5.3 (no `send` or `async` feature), 5.4 (hand-off primitives, explicit stop message, job region), 8 (raise, not return; error outside a coroutine; deadline default; instruction limit), 11 M3, 12, 15.

## Spike 4: lab runtime

Evidence: `spikes/s4/RESULTS.md`. Bone bn-1uu.

**Question.** Can spike 1's proxy path be tested deterministically under asupersync's lab runtime with virtual TCP, with resets, stalls and partial writes injected?

**Method.** Spike 1's `handle_client`, unchanged, run inside `run_async_under_lab_with_config` with a virtual origin, virtual clients and a virtual dialer. A `Wire` wrapper on every connection end counts bytes and injects resets and seeded short I/O. Traces compared at three levels: HTTP trace, lab schedule (`trace_fingerprint`, `steps_total`) and ciphertext byte counts.

| Mark (set in advance) | Measured | Result |
|---|---|---|
| Identical results across 100 seeds (read as: two runs of each seed give identical traces) | 0 mismatches in 100 seeds, 0.45 s for 200 runs; also 0 with 4 virtual workers and 1 to 7 byte I/O (1.2 s). Different seeds: 99 distinct completion orders | PASS |
| Fault injection for reset, stall and partial write | A test for each, each deterministic over 20 seeds; a 2 s virtual stall takes 3 ms | PASS |

**Condition.** Determinism holds only with an Ed25519 test PKI and fixed-length (20-byte) serials. With spike 1's ECDSA P-256 certificates, 28 of 100 seeds diverged with 4 workers and short I/O, because DER signatures are 70 to 72 bytes. rcgen's default serial also varies by one byte about 1 time in 128.

**Decision.** GO for lab-runtime tests of the engine.

**Limits.** asupersync's chaos does not reach virtual TCP, and there is no virtual resolver; both are teapot's to write. Not tried: an early ClientHello in the CONNECT segment, `LabInjectionRunner`, `ChildRegion` cancel in the lab, a seeded rustls `CryptoProvider`. A hang is reported only after `max_steps`. The faults found two gaps in spike 1's handler: the client is not watched during the body read, and there are no timeouts.

**Consequences.** Plan 5.4 (watch the client for the whole upstream wait), 6.3 (fixed-length serials, minter takes algorithm and clock), 11 M1 (harness pieces), 12 (environment overrides), 14 (Engine and Pass gate), 15.

## Spike 5: playpen and Chromium

Evidence: `spikes/s5/RESULTS.md`. Bone bn-37t.

**Question.** Do the pinned names, the control socket and Chromium with its own sandbox work inside `playpen run --pass`, and what escapes?

**Method.** playpen `8d659a4` and hallpass `df90119`, built fresh. Two settings: a private network namespace with a local TLS origin, and the real network with a pass listing example.com's two IPv4 addresses. Chrome for Testing 147.0.7727.15 driven over `--remote-debugging-pipe`; sandbox state read from `/proc`. Drops read from playpen's report; one run traced with strace for traffic playpen cannot see.

| Mark (set in advance) | Measured | Result |
|---|---|---|
| Zero drops for a clean run, background traffic included | 0 drops headless for 90 s, 0 headed, 0 on a WebRTC page with the final flags | PASS |
| The destination is named for a deliberate stray request | Named by address, protocol and port, also for a listed address on an unlisted port | PASS |
| Host client reaches a control socket made inside, through `--expose`: recorded either way | Works, 0.1 ms exchange | PASS |
| Chromium sandbox result recorded either way | Works headless and headed: renderers under seccomp 2 in their own nested user, PID and network namespaces | PASS |
| Chromium flag list for plan 9.1 confirmed, resolver rule included | Confirmed with changes; strace showed no DNS from Chromium and no QUIC | PASS |

The proxy reached a pinned name through the system resolver: `--host` writes `/etc/hosts`, and glibc and asupersync's `lookup_all` resolve it. An unpinned name fails in about 50 µs with `EAI_NONAME`. Without the two WebRTC settings, a WebRTC page sent 22 packets around the proxy. Blocked connects fail at once: `EHOSTUNREACH` for TCP, `ENETUNREACH` for IPv6 with no route (not counted by playpen), `EPERM` for UDP. Revocation: SIGTERM 1.0 s after the edit; window end: SIGTERM 38 ms after `valid_until`; SIGKILL 3 s later in both; exit 137.

**Decision.** GO for enforcement under playpen. Plan 1.5 point 4 made enforcement the default once the spike showed Chromium and the control socket working inside; both work, so the plan now recommends it on by default when a pass is attached and `playpen doctor` passes.

**Limits.** Headed ran once, for about 7.5 s, against example.com only. Only Chrome for Testing 147. No IPv6 destination. Crashpad wrote under `~/.config/google-chrome-for-testing` in every run; no fix tested. accounts.google.com and android.clients.google.com still reach the proxy as `CONNECT`s with every flag tried. The host's LAN address is not usable as a destination from inside, because pasta copies it into the sandbox.

**Consequences.** Plan 1.5 point 4, 9.1 (flag list, display variables, crashpad, leftover Google requests), 9.5 "Under playpen" (socket rules, error classes, timing, own stop before `valid_until`), 11 M1, 12, 13 (socket directory), 15.

## hallpass `names` check

Evidence: `spikes/hallpass-pin`, `notes/hallpass-api.md`. Bone bn-263.

**Question.** Does hallpass at `df90119` give the per-destination name restriction teapot asked for, and does it build as a library?

**Method.** The source and docs were read; a small crate pins the revision by a local absolute path with `default-features = false` and tests the semantics.

**Result.** Ten tests pass on 1.100.0. Exact names, no wildcards, refusal codes `name-required` and `name-not-listed`, unrestricted destinations still valid. `default-features = false` drops clap. playpen at `8d659a4` notes at start that it does not enforce `names`.

**Decision.** GO; plan 1.5 point 5 was closed then.

**Limits.** hallpass has no git remote and is not on crates.io. Revision `df90119` is proven only in `spikes/hallpass-pin`; the main workspace does not depend on it.

**Consequences.** Plan 1.5, 5.3, 9.5, 11 M1 (publication is a precondition of the gate), 12, 16.4.

## Licence, notices and skeleton

Bones bn-2oc, bn-2re, bn-1xa, bn-33c. Background: `docs/licensing.md`.

- Workspace of eight crates with the toolchain pinned to 1.100.0; `justfile` with `check`, `deny`, `notices`, `fmt` and `install`; CI on stable runs `just check` and `just deny`.
- Licence files `MIT OR Apache-2.0`. `THIRD-PARTY-NOTICES` generated by cargo-about from `about.toml` and `about.hbs`.
- 18 crates declare the rider: `asupersync`, `asupersync-macros`, `franken-decision`, `franken-evidence`, `franken-kernel`, `ftui`, and twelve `ftui-*` crates. `deny.toml` allows the rider for those 18 by name only. tokio is not in the dependency tree.
- cargo-about cannot emit the text of a `LicenseRef-*` licence, so `about.hbs` holds the rider text by hand, and generation warns once per rider crate.
- Workspace cold build with asupersync and ftui: about 1 min 34 s.

**Limits.** `cargo deny` does not run locally through the mise shim until a version is set; it runs in CI only. The workspace depends on the `ftui` facade, whose default features include crossterm (spike 2); M2 changes that to the `ftui-*` crates.

**Consequences.** Plan 1.1, 5.3, 12, 16.4.

## Open after M0

These needed the owner. Items 1 to 5 were decided on 2026-11-19 (plan 16.4):

1. **hallpass publication.** Decided: vendor a read-only snapshot of hallpass at `df90119` under `vendor/hallpass`, used by path with `default-features = false`, until a git remote or crates.io release exists (plan 1.5, 12).
2. **Enforcement default.** Decided: approved as the plan states it; on by default on Linux when a pass is attached and `playpen doctor` passes, with `--no-enforce` (plan 1.5 point 4).
3. **TUI tick period against idle CPU.** Decided: adaptive, 33 ms while flows arrive or within one second of input, 250 ms when idle; M2 confirms the numbers (plan 10.3).
4. **Exit codes** across teapot, hallpass and playpen. Decided: teapot keeps its five codes and translates the others' 2 ("refused") into 4 where it wraps them; hallpass and playpen do not change (plan 7).
5. **Whether any M6.5 feature returns** to the first release. Decided: none returns (plan 11).
6. **Local `cargo deny`.** Still open: set a cargo-deny version in mise so `just deny` runs locally, not only in CI.
