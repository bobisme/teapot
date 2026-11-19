# Teapot Plan Review (#2)

### Executive Summary

`notes/plan.md` is an unusually well-researched, cohesive design document. Its strongest architectural choices are the unified command registry shared across CLI, TUI, Lua, and the control socket; the sans-io `teapot-core` crate keeping hostile-input parsing decoupled from async runtimes; the honest, evidence-backed analysis of `asupersync`, `frankentui`, `hallpass`, and `playpen` constraints (including licensing and stable-Rust compilation spikes); and the clear separation between trustworthy **findings** and generous **leads**.

However, deeper cross-section analysis reveals several high-impact structural, security, and scalability gaps that will cause serious rework or safety regressions if left unresolved before M0/M1:

1. **Single-threaded Lua host blocks on active checks:** Putting proxy hooks, passive checks, leads, and network-calling active checks (`ctx:send`, 5s time-based SQLi probes) inside one `mlua` state on one OS thread will stall the entire proxy pipeline whenever an active check waits on I/O.
2. **Agent-safety contradiction:** Section 7.2 claims no teapot command can widen a pass and that teapot is safe to hand to an AI agent, yet the control socket exposes `pass detach`, `pass attach <arbitrary-file>`, `config set pass.*`, and unsandboxed `lua eval` (`os.execute`/`io.popen`).
3. **Browser traffic provenance & Chromium sandboxing:** Automated crawl and clearance-solver browsers share the same proxy listener as manual browsing, making strict pass/scope isolation unenforceable when `pass.relay = "allow"`; meanwhile, Section 9.5 considers Chromium `--no-sandbox` against untrusted security targets.
4. **Streaming/SSE deadlock & proxy forwarding semantics:** Section 6.5 buffers responses for rules/hooks/intercept before forwarding, breaking SSE, chunked streaming APIs, `100-continue`, and large downloads; forwarding unedited explicit-proxy requests byte-for-byte leaks `Proxy-Authorization` and sends absolute-form URIs to origin servers.
5. **TLS interception, wire-name normalization, storage amplification, and scanner explosion:** Leaf-cert minting omits IP SANs/cache bounds; shared-address checks miss `CONNECT` authority, duplicate `Host` headers, and canonicalization; per-row `headers` + synchronous FTS5 will bottleneck 500 req/s fuzzing; and `flows × insertion points × checks` without pre-probes, budgets, or a serialized timing lane will blow through hallpass ceilings and trigger timing false positives.

*(Note: This review complements [plan.review.1.md](plan.review.1.md) and focuses on distinct architectural, security, concurrency, storage, scanner, and CLI issues not already covered there.)*

---

### Proposed Changes

#### [High Impact, Low Effort] Change #1: Close the Agent-Safety & Policy-Lock Contradiction (Immutable Engine Policy + Restricted `lua eval`)

**Current State:**
Section 7.2 promises that teapot is "safe to hand to an agent" and that "no teapot command can widen a pass: only a person editing the file can." Section 13 adds that no command or control-socket request can widen a pass or alter `pass.relay` / `pass.required` *mid-job*. However, the CLI and control socket (Section 7.1) still expose `teapot pass detach`, `teapot pass attach <file>`, `teapot config set ...`, `teapot scope add *`, and unsandboxed `teapot lua eval '<code>'` (Section 8: "Scripts are trusted code... not sandboxed"). Between jobs, an autonomous agent talking to the control socket can detach the pass, attach a forged TOML pass from `/tmp`, set `pass.required = false`, or run `teapot lua eval 'os.execute("curl ...")'` directly inside the engine process.

**Proposed Change:**
Introduce an explicit engine-level **policy lock** (automatically active whenever the engine is started with `--pass`, `--enforce`, `TEAPOT_PASS`, or `--lock-policy`):
- Once policy-locked, the attached pass path, `pass.required`, `pass.relay`, and `playpen` enforcement are immutable for the engine's lifetime; `pass attach`, `pass detach`, and `config set pass.*` over the control socket or non-TTY CLI are refused.
- Separate `lua eval` from trusted host-exec scripts: disable Lua's `os`, `io`, `debug`, and `package.loadlib` libraries in `lua eval` (and reject `lua eval` altogether when `--lock-policy` is set unless `--allow-eval` is passed at engine startup).
- Explicitly state the threat-model boundary in Section 13: policy-lock prevents accidental or autonomous policy drift through teapot's CLI/socket, whereas containing an adversarial or untrusted agent sharing the host shell requires running inside `playpen` (or an OS container/VM).

**Rationale:**
Security boundaries that fail between jobs or via an adjacent CLI verb create a false sense of containment when users hand teapot to autonomous coding/security agents. Because the engine already owns the control socket and configuration state, pinning the engagement policy at startup and stripping OS-exec stdlib from `lua eval` is minimal code with major safety value.

**Benefits:**
- Makes Section 7.2's "no teapot command can widen a pass" guarantee actually true for the lifetime of an engine session.
- Prevents an AI agent from accidentally escaping `t.http`'s hallpass/scope gate via `teapot lua eval` or `teapot config set`.
- Clarifies exactly what teapot's policy lock guarantees vs. what `playpen` guarantees.

**Trade-offs:**
- Changing the attached pass or `pass.relay` during a policy-locked session requires restarting the engine (consistent with `playpen`'s existing rule that destinations and end time are fixed at start).
- Users relying on `os.execute` inside one-liner `lua eval` calls must either use a trusted script file under `.teapot/scripts/` or start the engine without `--lock-policy`.

**Implementation Notes:**
- Add an `EnginePolicyLock` struct populated at engine startup from CLI flags/env/config; check it inside the command registry middleware before dispatching `pass.*`, `config.set`, `scripts.trust`, and `lua.eval`.
- Use `mlua::StdLib` flags (`TABLE | STRING | UTF8 | MATH | COROUTINE`) for `lua eval` VMs instead of `StdLib::ALL_SAFE` + `IO`/`OS`.
- Add integration tests verifying that a policy-locked engine rejects `pass detach`, `pass attach`, `config set pass.required false`, and `lua eval 'os.execute(...)'` over the control socket.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -550,4 +550,4 @@
 - **Idempotent where possible.** `proxy start` when already running returns the running instance. `scope add` of an existing entry is a no-op.
 - **Blocking and non-blocking jobs.** `scan start --wait` blocks and exits non-zero if findings at or above `--fail-on` exist; without `--wait` it returns a job ID for `scan status`.
-- **Safe to hand to an agent.** Active commands refuse out-of-scope targets with exit 1 and name the `scope add` command. With a pass attached they also refuse anything the pass does not permit, and no teapot command can widen a pass: only a person editing the file can. Rate limits are on by default. Every state-changing command is written to the project's audit log.
+- **Safe to hand to an agent.** Active commands refuse out-of-scope targets and name the `scope add` command. When started with `--pass`, `--enforce`, `TEAPOT_PASS`, or `--lock-policy`, the engine pins its pass and policy settings for the lifetime of the process: control-socket clients cannot detach/swap the pass, relax `pass.*` config, trust new scripts, or execute arbitrary OS commands via `lua eval`. Rate limits are on by default. Every state-changing command is written to the project's audit log.
 - **"What should I look at next" is a command.** `teapot leads list --json` gives an agent a ranked work list, each lead with the command that follows it up.
@@ -1097,6 +1097,7 @@
 - Listener binds to loopback by default. Binding elsewhere requires an explicit address and prints a warning.
 - Control socket: mode 0600 in the user's runtime directory. No TCP control port; remote use goes through SSH (10.4).
-- The pass is read-only to teapot. No command, script or control-socket request can attach a wider pass to a running job, change `pass.relay` or `pass.required` mid-job, or continue after a refusal. A pass that cannot be read or validated permits nothing, as in hallpass itself.
+- The pass is read-only to teapot. When an engine starts with `--pass`, `--enforce`, `TEAPOT_PASS`, or `--lock-policy`, the attached pass path, `pass.relay`, `pass.required`, and script-trust state are locked for the lifetime of that engine: no command, script, or control-socket request can detach/replace the pass, relax policy, or continue after a refusal. A pass that cannot be read or validated permits nothing, as in hallpass itself.
+- `teapot lua eval` runs with `os`, `io`, `debug`, and `package.loadlib` removed, and is disabled while policy-locked unless explicitly opted in at engine startup (`--allow-eval`). Policy-lock prevents accidental or autonomous drift through teapot's interface; hard containment of an untrusted agent sharing the host shell requires `playpen` or OS-level isolation.
 - `teapot demo` binds its vulnerable app to loopback only. `proxy qr` needs the listener on a LAN address; it asks first, serves the setup page under a random path, and the existing non-loopback warning applies.
```

---

#### [High Impact, Low Effort] Change #2: Harden TLS Interception, Shared-Address Wire-Name Checks, and Hallpass Upstream/Budget Handling

**Current State:**
Section 6.3 mints a leaf certificate "for the SNI name" and caches it "in memory by name", with automatic pass-through after repeated client TLS failures (Sections 3.1, 4). Section 9.5 checks TLS SNI, `Host`, absolute-URI authority, and HTTP/2 `:authority` against shared-address name lists, routes upstream proxies by resolving locally and sending `CONNECT <ip>`, defers `wreq` IP pinning, and spends hallpass ceilings in per-job blocks of 100.

Several concrete protocol and enforcement edge cases are unaddressed:
1. **IP literals and missing SNI in TLS interception:** TLS RFC 6066 forbids IP literals in SNI. Connecting to `https://192.0.2.10/` sends no SNI, so leaf minting must fall back to the `CONNECT` authority and emit an **IP SAN** (not a DNS SAN). Leaf cert cache has no LRU bound (memory DoS), and cert constraints (SAN required, `BasicConstraints: CA:FALSE`, `EKU: serverAuth`, validity <= 398 days with `notBefore` backdated for clock skew) are omitted.
2. **Auto-passthrough safety hole:** Silently adding a host to `ignore-hosts` on repeated TLS failures disables inspection *and* bypasses HTTP-level `Host` name checks on shared-address pass destinations.
3. **Wire-name canonicalization & duplicate `Host` headers:** Section 9.5 omits `CONNECT` authority from checked names, ignores port stripping, case folding, trailing dots (`example.com.`), IDNA/Punycode normalization, and **duplicate `Host` headers** (which the lenient HTTP/1 parser preserves — if two `Host` headers exist, checking only the first allows the second to reach another tenant!).
4. **`wreq` internal redirects & upstream proxy raw-IP `CONNECT`:** `wreq` automatically follows redirects and manages its own pool unless explicitly disabled, which would bypass teapot's per-hop hallpass gate. Many corporate upstream proxies block `CONNECT <raw-ip>:443` or own split DNS; the failure behavior must be explicit rather than silently falling back to hostname `CONNECT`.
5. **Concurrent block-spend waste & half-races:** Independent per-job 100-unit blocks waste quota when multiple small jobs run concurrently, and `flows race --times 20` can open connections and then fail mid-race if it doesn't reserve all 20 units upfront.

**Proposed Change:**
- Specify leaf-cert minting rules (SNI with fallback to `CONNECT` target, DNS SAN vs. IP SAN, browser-compliant validity/EKU, bounded LRU cache of e.g. 2,048 entries, and custom `rustls` `ServerCertVerifier` wrapper to capture upstream chains even under `--insecure`).
- Restrict automatic pass-through: never auto-bypass in-scope hosts or name-restricted hallpass destinations; still enforce the hallpass address gate on `CONNECT` pass-through tunnels.
- Canonicalize all wire names (including `CONNECT` authority, SNI, every `Host` header, absolute-URI authority, `:authority`) via lowercase ASCII/IDNA, stripping port and trailing dot; reject conflicting duplicate `Host` headers on name-restricted destinations.
- Explicitly disable `wreq`'s automatic redirect following and connection-pool sharing across names/IPs; drive redirects one hop at a time through teapot's gate.
- Use a single engine-wide hallpass budget allocator (refilling in bounded blocks and doling out exact units to jobs) and require upfront reservation of all `N` units before `flows race` opens sockets. Document the strict fail-closed error when an upstream proxy rejects raw-IP `CONNECT` under a pass.

**Rationale:**
These are classic proxy and authorization-bypass edge cases. Fixing them in the design costs almost nothing now, whereas patching them after M1/M5 requires rewriting the TLS resolver, upstream connector, and budget accounting.

**Benefits:**
- HTTPS interception works reliably for IP-literal targets (common in hallpass engagements!) and modern Chrome/Safari certificate rules.
- Eliminates domain-fronting, duplicate-`Host`, trailing-dot, and `wreq` auto-redirect bypasses of hallpass name restrictions.
- Eliminates wasted ceiling spend across concurrent jobs and guarantees atomic quota checks for `flows race`.

**Trade-offs:**
- Strict fail-closed handling on corporate upstream proxies that reject raw-IP `CONNECT` means those environments require either direct egress, an explicitly approved upstream-proxy exception, or `playpen`.
- Rejecting duplicate conflicting `Host` headers on name-restricted destinations disables certain smuggling probes on shared CDN IPs (which is already the intended safety rule in Section 9.5).

**Implementation Notes:**
- Wrap `rustls::client::WebPkiServerVerifier` in a custom `RecordingVerifier` that captures the raw peer certificate chain and verification outcome into connection metadata before honoring `--insecure` / per-host overrides.
- Ensure `http://teapot.invalid/` only responds to `GET`/`HEAD` (never state-changing requests) and is disabled in reverse-proxy mode so it cannot collide with upstream targets.
- Add lab-runtime unit tests in Section 14 for IP-literal TLS SAN minting, duplicate `Host` headers, trailing-dot / uppercase / punycode names, and `flows race` upfront quota exhaustion.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -262,3 +262,3 @@
 - **Baselines.** Active checks learn which parts of a response vary on their own before judging a difference.
-- **Pinned clients.** A host whose clients keep rejecting our certificate is switched to pass-through, with a notice.
+- **Pinned clients.** An out-of-scope host whose clients keep rejecting our certificate is switched to pass-through, with a notice. In-scope hosts and name-restricted hallpass destinations are never auto-bypassed silently; teapot prompts or logs the exact `ignore-hosts` command instead.
 - **Next steps.** Text output ends with the likely next command; JSON output carries the same in `advice`.
@@ -383,16 +383,16 @@
 2. For `CONNECT host:port`: reply 200, then peek again. TLS goes to interception; anything else becomes a raw tunnel recorded as a TCP flow summary.
-3. Hosts matching `ignore-hosts` are tunnelled untouched.
-4. Interception: accept TLS with a rustls `ResolvesServerCert` that mints (or fetches from cache) a leaf certificate for the SNI name, ALPN `http/1.1`.
+3. Hosts matching `ignore-hosts` are tunnelled untouched (still subject to the hallpass address gate on the `CONNECT` target).
+4. Interception: accept TLS with a rustls `ResolvesServerCert` that mints (or fetches from a bounded LRU cache, e.g., 2,048 entries) a leaf certificate for the SNI name, falling back to the `CONNECT` authority when SNI is absent (including IP literals, which receive an IP SAN rather than a DNS SAN), ALPN `http/1.1`.
 5. Run the HTTP/1 loop: read request, run the pipeline (6.5), send upstream, read response, run the pipeline, reply.
 
 Certificates:
 
 - CA generated on first run in `~/.local/share/teapot/ca/`, key mode 0600, ECDSA P-256. `teapot ca show|export|install|regenerate`.
-- Leaf certificates are ECDSA P-256, minted in well under a millisecond, cached in memory by name.
-- `http://teapot.invalid/` served through the proxy offers the CA for download with per-platform instructions (mitmproxy's `mitm.it` idea).
+- Leaf certificates are ECDSA P-256 with `BasicConstraints: CA:FALSE`, `EKU: serverAuth`, proper DNS/IP SANs, `notBefore` backdated 24 hours for clock skew, and validity <= 365 days; minted in under a millisecond and cached in a bounded LRU cache.
+- `http://teapot.invalid/` served read-only (`GET`/`HEAD`) in explicit proxy mode offers the CA for download with per-platform instructions (mitmproxy's `mitm.it` idea). Disabled in reverse-proxy mode.
 
 Upstream:
 
 - Connection pool keyed by scheme, host, port, proxy and TLS settings.
-- Certificate verification on by default with the system roots. `--insecure` or a per-host rule disables it. The verification result is recorded on the flow either way.
+- Certificate verification on by default with the system roots via a custom `rustls` `ServerCertVerifier` wrapper that records the peer chain and verification outcome on the flow even when `--insecure` or a per-host override allows the connection.
 - Client certificates per host.
 - Upstream proxy support (HTTP `CONNECT`; SOCKS5 later).
@@ -718,8 +718,8 @@
 - The intended fix is in hallpass: an optional per-destination list of names that can only narrow ("this address, and only for these names"), which tools that do not speak names ignore. The hallpass agent has offered to add it; the plan assumes it (decision 1.5).
-- When a destination carries that list, teapot checks every name it is about to put on the wire against it: the TLS server name, the `Host` header, the authority in an absolute request line, and `:authority` once HTTP/2 exists. All of them, because they can differ. A mismatch is refused like an unlisted address.
+- When a destination carries that list, teapot canonicalizes (IDNA/Punycode, lowercase, port and trailing-dot stripped) and checks every name it is about to put on the wire against it: the `CONNECT` authority, TLS server name, every `Host` header (rejecting conflicting duplicate `Host` headers), the authority in an absolute request line, and `:authority` once HTTP/2 exists. All of them, because they can differ. A mismatch is refused like an unlisted address.
 - Checks that work by sending a foreign `Host` are skipped on such a destination and listed as skipped with the reason. They still run where the pass leaves the address unrestricted, which is the owner saying the whole address is theirs.
 - Relayed browser traffic is held to the same rule.
 - Until hallpass has the field, and for passes that do not use it, the same wire names must match teapot's scope for any traffic teapot originates. That is weaker, because scope is set by the operator and not by the owner, and `pass show` says so.
 - playpen sees packets and cannot enforce names; under enforcement this rule is still teapot's alone.
 
-One gate covers every backend. Through an upstream proxy, teapot resolves the name itself and asks the proxy to `CONNECT` to the permitted address. The `impersonate` backend is handed the address the same way; whether `wreq` lets us pin the address per request is to be confirmed when that backend is built. If it does not, hosts under a pass use that backend only under playpen (below), where the kernel holds it to the pass, and otherwise stay on the native backend.
+One gate covers every backend. Through an upstream proxy, teapot resolves the name itself and asks the proxy to `CONNECT` to the permitted address; if the upstream proxy refuses raw-IP `CONNECT` or local DNS cannot resolve the target, teapot fails closed with an actionable diagnostic rather than falling back to hostname `CONNECT`. The `impersonate` backend disables `wreq`'s automatic redirect follower (redirects are driven hop-by-hop through teapot's gate) and pins the resolved address per request; if `wreq` cannot pin per request, hosts under a pass use `impersonate` only under playpen (below) and otherwise stay on `native`.
@@ -742,6 +742,6 @@
 
-- A hallpass spend takes a file lock, re-reads the pass, verifies the whole ledger and syncs to disk. That is right for six phone calls and too slow per request for a fuzzer, so jobs spend in blocks (for example 100, shrinking as the ceiling nears) with the job ID as the note. Single replays spend 1.
+- A hallpass spend takes a file lock, re-reads the pass, verifies the whole ledger and syncs to disk. That is right for six phone calls and too slow per request for a fuzzer, so the engine maintains a shared in-process budget allocator that refills from hallpass in blocks (for example 100, shrinking as the ceiling nears) and distributes exact units across concurrent jobs. Single replays spend 1; `flows race --times N` reserves all `N` units upfront before opening connections.
 - A block that is not used up stays spent. hallpass has no refund, and the count erring high is the safe direction.
```

---

#### [High Impact, Low Effort] Change #3: Establish Single Source of Truth in `.teapot/` and Clarify Engine/TUI Lifecycle

**Current State:**
Section 6.6 creates a dual source of truth: `.teapot/config.toml` holds "project settings (scope, rules, sessions)", while `project.db` *also* contains `scope`, `rules`, and `sessions` tables (and omits `hosts` and the attached pass path). Meanwhile, Section 5.1 specifies that `teapot` (TUI) starts the engine *in-process* if none is running, otherwise attaches — but does not define what happens when a user quits the TUI (`q`) or loses SSH while a scan, browser, or external CLI agent is using that engine, nor how `--enforce` works when starting the TUI interactively.

**Proposed Change:**
1. **Single source of truth per entity:**
   - `.teapot/config.toml` owns declarative, human-editable, non-secret project configuration: `scope`, `rules`, `hosts` (pinned names), `pass` path & policy settings, proxy/rate/budget defaults, and browser config. CLI/TUI mutations update `config.toml` atomically (temp file + rename) and notify the running engine.
   - `.teapot/project.db` owns runtime, high-churn, and sensitive state: `flows`, `messages`, `blobs`, `ws_messages`, `sessions` (live cookies, headers, CSRF state, expiry state), `clearances`, `findings`, `leads`, `sitemap_nodes`, `params`, `api_specs`, `jobs`, `baselines`, and `events`. (Portable session/macro templates live in `.teapot/macros/*.toml` using symbolic session references, never live cookies.)
2. **Engine/TUI lifecycle:**
   - Quitting a TUI that owns an in-process engine while jobs, intercepted flows, or launched browsers are active prompts the user (stop all vs. cancel quit; or if detached background mode is used, detach while keeping the engine alive).
   - Clarify `--enforce` TUI mode: `teapot --enforce` runs `playpen` around the engine (with `--display` when headed browser support is needed); either the TUI runs inside the sandbox attached to the inherited TTY, or `teapot proxy start --enforce --detach` runs the sandboxed engine and `teapot` attaches from the host via the `--expose`d control socket.

**Rationale:**
Having two mutable stores for `scope`, `rules`, and `sessions` guarantees drift the first time a user hand-edits `config.toml` or copies a project directory. Keeping live session cookies out of `config.toml` also reinforces credential hygiene (users routinely commit `config.toml` to git). Defining TUI quit behavior prevents accidental loss of 20-minute scans or orphaned browser processes.

**Benefits:**
- Zero ambiguity over where `scope`, `rules`, `hosts`, `pass`, and `sessions` live.
- `config.toml` stays clean, diffable, and free of live session cookies/tokens.
- Predictable shutdown/detach behavior when humans and agents share a session.

**Trade-offs:**
- External hand-edits to `config.toml` while an engine is running require either an explicit reload command (`teapot config reload`) or a file watcher (respecting policy-lock so `pass.*` edits cannot weaken a locked engine).

**Implementation Notes:**
- Remove `scope` and `rules` from the SQLite table list (or store only immutable snapshot IDs on `jobs`/`baselines` for reproducibility).
- Add `clearances` to the SQLite schema so bot-protection clearances persist cleanly across pauses/restarts within their TTL.
- Ensure TUI signal handlers (`SIGHUP`/`SIGTERM`) flush the store and terminate child browser processes cleanly when the TUI owns the engine.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -293,5 +293,5 @@
 - The engine owns the proxy, the store writer, the Lua host and the command registry.
-- `teapot proxy start` runs it headless. `teapot` (TUI) starts it in-process if none is running for the project, otherwise attaches.
+- `teapot proxy start` runs it headless. `teapot` (TUI) starts it in-process if none is running for the project, otherwise attaches. Quitting a TUI that owns an in-process engine prompts if jobs, paused intercepts, or launched browsers are active; under `--enforce`, the user can either run the TUI directly inside `playpen` on the inherited TTY or start the engine headless (`teapot proxy start --enforce --detach`) and attach from outside over the `--expose`d socket.
 - Either way the engine exposes a control socket, so an agent can drive the session a human is watching.
@@ -440,10 +440,10 @@
   project.db        SQLite, WAL
   blobs/ab/cdef…    bodies over 256 KB, named by BLAKE3 hash
-  config.toml       project settings (scope, rules, sessions)
+  config.toml       declarative project config (scope, rules, hosts, pass path, rates, browser)
   scripts/          project Lua scripts and check overrides
 ```
 
 - Project lookup: `--project <dir>`, else the nearest `.teapot/` walking up from the working directory, else a default scratch project under `~/.local/share/teapot/projects/default`. `teapot projects init` creates one here.
-- Tables: `flows`, `messages`, `headers`, `blobs` (small bodies inline, deduplicated by hash), `ws_messages`, `findings`, `leads`, `sessions`, `macros`, `scope`, `rules`, `sitemap_nodes`, `params`, `api_specs`, `jobs` (crawl, scan, fuzz runs), `baselines`, `events` (audit log of commands run, each with the pass ID and digest in force).
+- Single source of truth: `config.toml` owns declarative, non-secret configuration (`scope`, `rules`, `hosts`, `pass` path and policy, rates, browser settings) and is updated atomically by CLI/TUI commands. `project.db` owns runtime and sensitive state: `flows`, `messages`, `blobs` (small bodies inline, deduplicated by hash), `ws_messages`, `findings`, `leads`, `sessions` (live cookies, headers, CSRF tokens), `clearances`, `sitemap_nodes`, `params`, `api_specs`, `jobs` (crawl, scan, fuzz runs, with config snapshots), `baselines`, `events` (audit log of commands run, each with the pass ID and digest in force).
 - Macros are also written as TOML under `.teapot/macros/` so they can be read, edited and committed.
```

---

#### [High Impact, High Effort] Change #4: Redesign the Lua Host for Non-Blocking Active Checks (Separate Hook VM from Coroutine/Pool Worker VMs)

**Current State:**
Section 5.4 states: "Lua host thread: owns the Lua state (not `Send`). The engine sends a hook call and awaits a oneshot reply." Section 8 repeats: "One Lua state on its own thread." At the same time, Section 2 (Principle 5), Section 3.3, and Section 8.2 make **all built-in passive checks, leads, and active checks Lua scripts**, where active checks call `ctx:send(point:with(payload))`, `ctx:baseline()`, and `ctx:timing(...)`.

This architecture contains a severe concurrency bottleneck:
- If an active check calls `ctx:send(...)` — especially a 5-second time-based SQLi or OS command-injection probe — and blocks the single Lua OS thread awaiting the HTTP response, **every proxy `request`/`response` hook, every passive check, every lead rule, and every other active check in the entire engine freezes for 5 seconds**.
- Even with non-time-based probes (e.g., 50 ms RTT), a single blocking Lua thread caps the entire active scanner at 20 requests/sec regardless of configured concurrency, and completely serializes proxy traffic behind scanning.

**Proposed Change:**
Split the Lua runtime in `teapot-lua` into two cleanly separated roles:
1. **Hot-path Hook VM (1 dedicated thread):** Runs fast, synchronous proxy hooks (`request`, `response`, `websocket_message`, `flow_error`, `tls_connect`). Network-sending calls (`t.http.send`, `ctx:send`) are forbidden here.
2. **Background Worker Pool (`N` worker threads, e.g., 2–4, each owning a Lua VM with coroutine scheduling):** Runs passive checks, lead rules, Lua commands, and active checks. Inside active checks, `ctx:send`, `ctx:baseline`, and `ctx:timing` **yield the Lua coroutine** back to the worker loop while the HTTP request executes concurrently on `asupersync`, resuming the coroutine when the response arrives. This supports hundreds of concurrent in-flight scan probes across a handful of lightweight Lua VMs (~200 KB RAM each) with zero proxy-hook blocking.
3. **Engine-backed `t.store`:** Because multiple Lua VMs now exist, back `t.store` by a thread-safe engine KV store (persisted in SQLite or an `Arc<RwLock<...>>` cache) rather than an in-VM Lua table.
4. **Update M0 Spike 3:** Exercise both hot-path hook overhead *and* concurrent coroutine-yielding `ctx:send` active checks under load before committing to the `mlua` threading design.

**Rationale:**
A Lua 5.4 state is tiny (~100–200 KB) and `mlua` natively supports Lua coroutines (`mlua::Thread::resume`). Separating synchronous proxy hooks from coroutine-driven background check workers eliminates the single biggest throughput cliff in the entire plan without introducing `tokio` (`mlua`'s coroutine yield/resume is pure synchronous Rust driven by our own channel loop bridged to `asupersync`).

**Benefits:**
- Active scans (including 5–10 second time-based checks) run at full configured concurrency without ever adding latency to proxied browser traffic.
- Passive checks and lead rules scale across cores instead of contending with hot-path hooks.
- Per-hook instruction limits stay clean and isolated from yielded active-check coroutines.

**Trade-offs:**
- Scripts cannot share mutable Lua global variables between a hot-path hook and an active check; cross-VM state must go through `t.store` (which is cleaner and safer anyway).
- Requires implementing a small coroutine scheduler loop on the worker threads (~150 lines of Rust in `teapot-lua`) and careful coroutine lifecycle cleanup on job stop/cancellation.

**Implementation Notes:**
- Each active check invocation spawns a `mlua::Thread` (coroutine) inside a worker VM; calling `ctx:send(req)` yields a Rust `PendingRequest { ticket_id, req }` value, which the worker sends to `asupersync` via a bounded channel and polls alongside incoming completions.
- When a job is cancelled (`teapot stop` or pass revocation), drop the pending coroutine handles and discard late HTTP completions by `ticket_id`.
- Measure both hook round-trip latency and 50-concurrent-coroutine active-check throughput in M0 Spike 3.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -282,4 +282,5 @@
             │                 │                ▼  │ hooks                                          │
-            │                 │           Lua host (own thread)                                    │
+            │                 │           Lua hook VM (1 thread, sync only)                        │
+            │                 │           Lua worker pool (passive/leads/active coroutines)        │
             │                 ▼                                                                    │
@@ -344,4 +345,5 @@
 - **Store writer thread**: owns the write connection. Receives batches from the event bus and commits every 50 ms or 500 events. Readers use their own WAL connections.
-- **Lua host thread**: owns the Lua state (not `Send`). The engine sends a hook call and awaits a oneshot reply.
+- **Lua hook thread**: owns one Lua state strictly for fast, synchronous proxy hooks (no network I/O). The engine sends a hook call and awaits a oneshot reply with a deadline.
+- **Lua worker pool** (2–4 threads, each with its own Lua state): runs passive checks, lead rules, Lua commands, and active checks. Active-check helpers (`ctx:send`, `ctx:baseline`, `ctx:timing`) yield the Lua coroutine while `asupersync` executes the network I/O, allowing hundreds of concurrent in-flight probes without blocking hooks or other checks.
 - **TUI thread**: frankentui's loop.
@@ -573,3 +575,3 @@
 
-`mlua` with vendored Lua 5.4. One Lua state on its own thread. Scripts are trusted code, as mitmproxy add-ons are; this is documented, not sandboxed. Runaway scripts are stopped by an instruction-count limit per hook call.
+`mlua` with vendored Lua 5.4. One dedicated Lua VM thread handles synchronous hot-path hooks (`request`, `response`, `websocket_message`), while a bounded pool of worker Lua VMs handles passive checks, leads, commands, and coroutine-yielding active checks so network I/O never blocks proxy traffic. Scripts are trusted code, as mitmproxy add-ons are; this is documented, not sandboxed. Runaway hooks and check steps are stopped by an instruction-count limit per resume.
 
@@ -601,3 +603,3 @@
 - **Leads:** `t.lead{ id, title, weight, run = function(flow) … end }` (9.6).
-- **Engine access:** `t.http.send` (bound by scope and pass like everything else), `t.flows.list/get`, `t.sessions`, `t.scope`, `t.findings`, `t.store` (per-script key/value), `t.log`.
+- **Engine access:** `t.http.send` (bound by scope and pass like everything else; disallowed inside synchronous proxy hooks), `t.flows.list/get`, `t.sessions`, `t.scope`, `t.findings`, `t.store` (engine-backed thread-safe per-script key/value, shared across VMs), `t.log`.
 - **Commands:** `t.command` registers a command that then exists in the CLI, the TUI palette and the control socket. `t.cmd("flows.replay", {…})` calls any command.
@@ -988,3 +990,3 @@
 - Spike 2: frankentui `=0.7.0` on stable. Confirm the widget inventory and the `Subscription` bridge against the 0.7.0 API. A list fed by the bridge at 5,000 events per second; measure latency and CPU. If it falls short, repeat with the seal approach (own loop on the lower-layer crates).
-- Spike 3: `mlua` on its own thread; a hook round trip from an asupersync task; measure per-call overhead.
+- Spike 3: `mlua` hook VM round trip from an asupersync task plus a worker VM running 50 concurrent coroutine-yielding `ctx:send` active checks while proxy hooks run; measure per-call hook overhead and verify zero hook stalling during simulated 2 s check delays.
 - Spike 4: the same proxy path under asupersync's lab runtime with virtual TCP, to confirm deterministic tests are practical.
```

---

#### [High Impact, High Effort] Change #5: Isolate Engine-Managed Browsers from Manual Proxy Traffic and Prohibit Silent `--no-sandbox` Fallback

**Current State:**
Sections 9.1 (browser crawler) and 9.4 (bot-protection clearance solver) launch headless Chromium pointed at teapot's proxy (`127.0.0.1:8080`) with `--remote-debugging-pipe` and a throwaway `--user-data-dir`. Section 9.5 says crawl traffic is *originated* (strictly bound by pass and scope), while manual browser traffic follows `pass.relay` ("allowed and tagged `off-pass` by default"). Meanwhile, Section 9.5 (line 788) lists `--no-sandbox` as an option if Chromium fails to start inside `playpen`'s nested user namespace.

Three concrete problems arise:
1. **Unidentifiable browser provenance:** Because manual `teapot browser`, the crawl browser, and the clearance-solver browser all hit `127.0.0.1:8080`, the proxy cannot reliably tell which TCP connection belongs to a crawl job vs. a human user. A page visited by the crawler that executes `fetch("https://third-party.example/")` or redirects off-scope will either slip through under `pass.relay = "allow"` or be misattributed as `origin = proxy` instead of `origin = crawl`.
2. **Host-compromise risk from `--no-sandbox`:** Running Chromium with `--no-sandbox` while crawling **hostile, untrusted security targets** strips away Chrome's renderer sandbox; a single browser memory-corruption bug gives a malicious target arbitrary code execution as the user (and inside `playpen`, access to the mounted `.teapot/` project directory and `--expose`d socket).
3. **Underspecified CDP pipe and profile cleanup:** `--remote-debugging-pipe` uses file descriptors 3 and 4 with **NUL (`\0`) byte framing** (not stdin/stdout, not newlines), and throwaway Chromium profiles grow to 50–200 MB and leak on crash/SIGKILL if not managed under a tracked temp directory.

**Proposed Change:**
- **Dedicated per-job proxy identity:** Spawn an ephemeral loopback listener (e.g., `127.0.0.1:0`, owned by the engine and bound to the job ID and origin `crawl` or `clearance`) for every engine-managed Chromium instance. All traffic arriving on that listener is tagged with the exact `origin` and `job_id`, unconditionally enforced against scope + hallpass (even when `pass.relay = "allow"`), and counted against the job's budget.
- **No silent `--no-sandbox`:** If Spike 5 finds that Chromium's own sandbox cannot start inside `playpen`'s nested user namespace, refuse to launch enforced browsers by default and require an explicit `--unsafe-browser-no-sandbox` opt-in with a prominent warning (or run headless crawl outside only when no pass enforcement is active).
- **Explicit CDP & profile lifecycle:** Document fd 3/4 NUL-delimited CDP transport, Chromium `--disable-background-networking` / `--disable-component-update` / `--disable-sync` flags (reducing off-pass background noise and playpen drop alerts), and automatic sweeping of stale throwaway profile directories under `$XDG_RUNTIME_DIR/teapot/browser-profiles/` on startup and shutdown.

**Rationale:**
In a security testing tool, automated browsers are both a **scope-escape vector** (JS on a target page can trigger arbitrary cross-origin requests) and an **attack surface** (target pages are hostile). Giving managed browsers their own ephemeral proxy listener cleanly solves attribution, pass enforcement, and concurrency in one stroke with minimal overhead.

**Benefits:**
- Guarantees 100% accurate `origin` (`crawl` / `clearance` vs. `proxy`) and strict pass/scope enforcement for automated browsers regardless of `pass.relay`.
- Prevents silently disabling Chrome's security sandbox when visiting untrusted targets.
- Eliminates Chrome background-update/telemetry noise that would otherwise pollute playpen's drop report and fail the "zero dropped packets" goal.
- Prevents `/tmp` disk exhaustion from crashed headless browser profiles.

**Trade-offs:**
- One extra ephemeral loopback socket per active browser job (negligible OS cost, stays inside `playpen`'s private loopback).
- Wiring fd 3/4 cleanly across `Command::spawn` on Unix requires careful `dup2`/`CLOEXEC` handling (well-tested via `command-fds` or a tiny audited `pre_exec` helper).

**Implementation Notes:**
- Pass Chromium flags that silence background phone-home traffic (`--disable-background-networking`, `--disable-component-update`, `--disable-sync`, `--metrics-recording-only`, `--no-first-run`, `--disable-default-apps`, `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"` so Chromium never leaks DNS outside the proxy!).
- Notice that `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"` also eliminates direct DNS/QUIC/WebRTC leaks from Chromium even without `playpen`!
- Test Chromium's background drop count in M0 Spike 5 so the "zero dropped packets" invariant is actually achievable.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -631,5 +631,7 @@
 
-- Launches headless Chromium with the same throwaway profile, proxy setting and CA pin as `teapot browser`.
-- Because the browser's traffic goes through our proxy, the crawler does not have to extract requests from the page. Its only job is to make the app exercise itself; every API call it triggers is captured as a normal flow.
-- Control is the Chrome DevTools Protocol over `--remote-debugging-pipe` (JSON messages on two file descriptors), handled on a plain thread. No WebSocket client and no browser-automation crate, so nothing pulls tokio in.
+- Launches headless Chromium with a tracked throwaway profile (under `$XDG_RUNTIME_DIR/teapot/browser-profiles/`, cleaned on exit and swept on startup), the CA SPKI pin, background-networking/DNS-leak suppression flags (`--disable-background-networking`, `--disable-component-update`, `--no-first-run`, `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"`), and a **dedicated ephemeral loopback proxy listener** (`127.0.0.1:0`) bound to that job.
+- Because each managed browser (crawler or clearance solver) uses its own job-scoped listener, the engine unambiguously tags every triggered request with `origin = crawl` (or `clearance`) and `job_id`, enforces strict scope and hallpass rules regardless of `pass.relay`, and never mixes automated traffic with manual browsing.
+- Control is the Chrome DevTools Protocol over `--remote-debugging-pipe` (NUL-delimited JSON messages on file descriptors 3 and 4), handled on a plain thread. No WebSocket client and no browser-automation crate, so nothing pulls tokio in.
 - Per page: wait for the network to go quiet, collect links and client-side routes, then work through interactive elements (buttons, menu items, tabs, inputs, forms) and watch for new requests, route changes or DOM changes after each.
@@ -787,3 +789,3 @@
 
-Not yet known, and added to M0: whether Chromium starts inside playpen's nested user namespace with its own sandbox on (if not, the choice is between `--no-sandbox` for the throwaway profile and no enforced browser), and the control-socket question in the table.
+Not yet known, and added to M0: whether Chromium starts inside playpen's nested user namespace with its own sandbox on, and the control-socket question in the table. If Chromium's renderer sandbox cannot run inside playpen, teapot must **never** enable `--no-sandbox` silently against untrusted targets; it fails closed unless the operator passes an explicit `--unsafe-browser-no-sandbox` opt-in with a warning.
 
```

---

#### [High Impact, High Effort] Change #6: Split the Flow Pipeline into Header-Phase and Body-Phase for Streaming, SSE, and Proxy Normalization

**Current State:**
Section 6.5 defines a single linear pipeline where rules, Lua `request`/`response` hooks, intercept, and session learning execute before forwarding upstream or returning to the client. Meanwhile, Sections 3.1 and 6.6 state that bodies above 20 MB stream through the proxy and are stored truncated. Additionally, Section 6.2 says an unedited message is forwarded "byte for byte", and claims support for pipelining and `100-continue` without specifying proxy hop-by-hop normalization, zero-body response framing, loop detection, or concrete resource/timeout caps.

This leaves four major functional bugs in the core proxy:
1. **Streaming & SSE deadlock:** Server-Sent Events (`text/event-stream`), chunked NDJSON/LLM streams, WebSockets/long-polling, and large downloads (>20 MB) cannot wait for EOF before running `response` hooks or forwarding chunks to the client.
2. **Explicit-proxy forwarding breaks origin servers & leaks credentials:** Forwarding an unedited explicit-proxy request byte-for-byte sends an absolute-form URI (`GET http://example.com/a HTTP/1.1`) and `Proxy-Authorization` / `Proxy-Connection` headers directly to the origin server.
3. **Protocol framing & proxy loop gaps:** `HEAD` responses, `204`, `304`, and `1xx` carry no body regardless of `Content-Length`; HTTP/1.0 responses can be close-delimited (EOF); and a misconfigured `map-remote` rule or proxy target pointing at teapot's own listen address triggers an infinite self-proxy loop.
4. **Missing concrete limits:** No defaults for header size/count caps, per-phase timeouts, max concurrent connections, or decompression bomb limits (ratio + decoded byte cap).

**Proposed Change:**
- **Two-phase flow pipeline:** Split both request and response pipelines into a **headers phase** (`request_headers` / `response_headers`) and a **body phase** (`request` / `response`). During the headers phase, rules or hooks (or automatic heuristics: `Content-Type: text/event-stream`, `Content-Length > stream_threshold`, or streaming rules) can mark a flow `stream = true`. Streamed flows forward chunks incrementally as they arrive, skip full-body hooks/intercept, and capture a prefix up to `max_stored_body` (default 20 MB). If an unstreamed chunked body exceeds the buffer limit mid-transfer, cut over to streaming immediately.
- **Separate capture fidelity from proxy forwarding:** Record exact client wire bytes for inspection, and keep a `raw_send` path for smuggling/raw replays. For normal proxy forwarding to an origin server, rewrite absolute-form request targets to origin-form, strip `Proxy-Authorization`, `Proxy-Connection`, and hop-by-hop headers listed in `Connection`, and relay `Expect: 100-continue` end-to-end before reading the client body.
- **Explicit HTTP/1 edge cases & limits:** Handle zero-body responses (`HEAD`, `1xx`, `204`, `304`), HTTP/1.0 close-delimited bodies (marking the upstream socket non-reusable), sequential client-pipeline buffering (avoiding head-of-line response concurrency), proxy loop detection (refusing connections targeting teapot's own listener or exceeding a hop-guard header), and concrete configurable limits (64 KB max header block, 256 max headers, 30 s header/connect timeouts, 100× max decompression ratio / 20 MB max decoded inspection size, chained `Content-Encoding` depth <= 3).

**Rationale:**
Modern web apps heavily rely on SSE and streaming chunked responses (dashboards, chat/AI UIs, notifications). Discovering in M2 that proxying an SSE endpoint hangs the browser requires refactoring the entire connection task and Lua hook contract. Getting the two-phase pipeline right in M1 makes streaming, large uploads/downloads, and `100-continue` work cleanly from day one.

**Benefits:**
- Proxied browsers work seamlessly with SSE, streaming APIs, large file uploads/downloads, and `Expect: 100-continue`.
- Eliminates `Proxy-Authorization` credential leaks to origin servers and compatibility failures with strict origin servers.
- Protects the engine against memory exhaustion, decompression bombs, slowloris connections, and accidental infinite proxy loops.

**Trade-offs:**
- Adds `request_headers` and `response_headers` hook points to the Lua API alongside `request` and `response` (standard in mitmproxy, where `requestheaders`/`responseheaders` exist for this exact reason).
- Streaming cutover mid-body means body-mutating rules cannot run on responses exceeding the buffer threshold (recorded clearly as a flow annotation).

**Implementation Notes:**
- In `teapot-core`, represent the codec's framing decision explicitly as an enum (`Empty`, `FixedLength(u64)`, `Chunked`, `UntilEof`) taking request method (`HEAD`) and status code (`1xx`/`204`/`304`) as inputs.
- For `flate2` `deflate` decoding, support both zlib-wrapped and raw-deflate fallback since real servers send both under `Content-Encoding: deflate`.
- Test SSE streaming, `HEAD` with non-zero `Content-Length`, `Expect: 100-continue`, `Proxy-Authorization` stripping, and a decompression bomb fixture in M1.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -373,5 +373,6 @@
 - **Read side** is lenient: bare LF, whitespace before the colon, obsolete line folding, duplicate or conflicting length headers, invalid characters. Each oddity is recorded as an anomaly on the flow rather than rejected. When a message cannot be framed at all, the connection switches to raw relay and the flow is marked `malformed`.
-- **Write side** is exact: an unedited message is forwarded byte for byte. An edited message is re-serialised from the header list, with `Content-Length` fixed up unless the user turns that off (needed for smuggling tests).
-- Handles `CONNECT`, `Upgrade` (hands the stream to the WebSocket relay or a raw tunnel), `100-continue`, chunked bodies with trailers, and pipelining.
+- **Write side** separates byte-exact capture and raw replay from standard proxy forwarding: exact client wire bytes are always preserved for inspection, and raw replay/smuggling sends verbatim bytes with optional `Content-Length` override. Standard proxy forwarding to an origin server converts absolute-form targets to origin-form, strips `Proxy-Authorization`, `Proxy-Connection`, and hop-by-hop `Connection` headers, and preserves remaining headers in exact order and casing.
+- Handles `CONNECT`, `Upgrade` (hands the stream to the WebSocket relay or a raw tunnel), `100-continue` (relayed before buffering the body), zero-body responses (`HEAD`, `1xx`, `204`, `304`), HTTP/1.0 close-delimited bodies, chunked bodies with trailers, and sequential pipelined reads within a bounded read-ahead buffer.
+- Enforces configurable resource and safety caps: max header block (64 KB), max header count (256), per-phase timeouts (connect, TLS, headers, idle keep-alive), proxy loop detection (refusing self-targets and excessive `Via`/loop hops), and bounded body decompression (max chain depth 3, max 100× expansion ratio, max 20 MB decoded inspection size, supporting both zlib and raw `deflate`).
 - Fuzzed with `cargo-fuzz` from the first commit, since it parses attacker-controlled input.
@@ -426,7 +427,9 @@
 Each request and response passes through ordered stages. Lua hooks and built-in features are both just stages.
 
-Request: scope tagging → session application (cookies, headers, token refresh) → rules (block, map, modify) → Lua `request` hooks → intercept (if a rule matches) → upstream.
+Both directions run in two phases — **headers** then **body** — so streaming traffic (`text/event-stream`, chunked streams, or bodies above the streaming threshold) never deadlocks waiting for EOF:
 
-Response: decode for inspection (forwarded bytes untouched unless edited) → rules → Lua `response` hooks → intercept → session learning (new cookies, logged-out detection) → client → passive checks (off the hot path) → store.
+- **Request:** `request_headers` (scope tagging, header rules, Lua `request_headers` hooks, streaming decision) → if buffered: session application (cookies, headers, token refresh) → body rules → Lua `request` hooks → intercept (if a rule matches) → upstream. If streamed: forward headers and chunks incrementally while recording up to the capture cap.
+- **Response:** `response_headers` (header rules, Lua `response_headers` hooks, auto-stream for `text/event-stream` or `Content-Length` above threshold) → if buffered (cutting over to streaming if a chunked body exceeds the buffer limit): decode for inspection (forwarded bytes untouched unless edited) → body rules → Lua `response` hooks → intercept → session learning (new cookies, logged-out detection) → client → passive checks (off the hot path) → store.
 
 A stage may edit the message, answer it locally, drop it, or tag it. Every edit is recorded so the flow shows both what the client sent and what went upstream.
@@ -598,3 +601,3 @@
 
-- **Hooks:** `request`, `response`, `websocket_message`, `flow_error`, `tls_connect`, `start`, `stop`. Each takes an optional filter so the host only crosses into Lua for matching flows.
+- **Hooks:** `request_headers`, `request`, `response_headers`, `response`, `websocket_message`, `flow_error`, `tls_connect`, `start`, `stop`. Each takes an optional filter so the host only crosses into Lua for matching flows.
 - **Flow objects:** read and write access to method, URL parts, ordered headers, body (raw, text, JSON, form), plus `flow:tag`, `flow:note`, `flow:drop`, `flow:respond{…}`, `flow:intercept`.
```

---

#### [High Impact, High Effort] Change #7: Optimize SQLite Storage and Deduplicate FTS5 Indexing by Body Hash

**Current State:**
Section 6.6 stores a normalized `headers` table (at ~25 request+response headers per flow, 100,000 flows = ~2.5 million `headers` rows) and maintains an FTS5 index over URLs, header text, and decoded text bodies. Section 5.4 commits store batches every 50 ms or 500 events on one writer thread, while readers use WAL connections.

Under real security-testing workloads (e.g., a fuzzer or active scanner running 300–500 req/s, where 90–98% of responses are identical 404s, 403s, or baseline HTML pages):
1. Inserting 500 flows × 25 headers = 12,500+ row inserts and index updates every 50 ms will saturate SQLite's single writer thread.
2. Synchronously decoding and FTS5-indexing every response body inside the hot commit transaction causes heavy write amplification and periodic FTS5 b-tree merge stalls (hundreds of milliseconds to seconds).
3. Long-running TUI or `flows tail` WAL readers that keep read transactions open prevent SQLite WAL checkpointing, allowing `project.db-wal` to grow to gigabytes.

**Proposed Change:**
- **Eliminate the per-row `headers` table:** Store raw ordered headers as a compact binary/CBOR/postcard blob directly on `messages` (preserving exact bytes, order, casing, and duplicates), and promote high-frequency filter fields (`method`, `host`, `port`, `path`, `status`, `content_type`, `req_len`, `res_len`, `duration_ms`, `origin`, `session`, `in_scope`, `is_noise`) to indexed columns on `flows`.
- **Content-addressed FTS5 (`blob_fts`) on a background indexing pass:** Deduplicate text body indexing by BLAKE3 `blob_hash` — each unique decoded text body is indexed **once** regardless of how many thousands of fuzz/scan flows reference it. Keep a separate compact `flow_meta_fts` (URL + header text) or index both asynchronously in small background batches (yielding to hot capture writes) so FTS5 merges never stall proxy ingestion.
- **Explicit WAL hygiene:** Require all read connections to use short-lived transactions (never holding a read snapshot across UI frames or `flows tail` idle waits), and run periodic `PRAGMA wal_checkpoint(PASSIVE)` (with `wal_autocheckpoint` tuned and `TRUNCATE` on clean shutdown).

**Rationale:**
Fuzzing and active scanning produce extreme body duplication and high write rates. Content-addressed FTS5 + denormalized header storage is a 10×–20× reduction in SQLite row writes and index size while keeping full-text body search (`res.body:"stack trace"`) fast via a simple `JOIN` or `IN (SELECT blob_hash FROM blob_fts WHERE ...)`.

**Benefits:**
- Sustain 500–5,000 flows/sec capture bursts without writer-thread stalls or multi-gigabyte WAL files.
- 5×–10× smaller `project.db` on disk after fuzzing/scanning sessions.
- Preserves exact raw header fidelity while keeping `flows list` SQL queries index-only.

**Trade-offs:**
- Filter queries on arbitrary uncommon headers (`req.header:x-custom=foo`) that are not promoted columns will evaluate via FTS/header-meta index or scan matching flow rows rather than an indexed `headers` join (fast in practice when combined with `host:`/`status:`/`origin:` predicates, and far faster on write).
- Asynchronous FTS indexing means a brand-new flow's body may take a few hundred milliseconds to appear in full-text body search (acceptable; report indexing lag in status if non-zero).

**Implementation Notes:**
- In `teapot-store`, add a `blobs_text_indexed` flag or `blob_fts(blob_hash UNINDEXED, text)` table so inserting a flow referencing an already-indexed `blob_hash` does zero FTS work for the body.
- Set SQLite pragmas on open: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `temp_store=MEMORY`, `cache_size=-32000` (32 MB), `busy_timeout=5000`.
- Benchmark 100,000 flows (mixing realistic browsing + 80% duplicate fuzz responses) in M1/M2 for both ingest throughput and `flows list` + FTS search latency.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -343,3 +343,3 @@
 - **asupersync runtime** (multi-thread): all network I/O. Structured concurrency suits a proxy: each connection is a region, and closing it cancels its upstream work.
-- **Store writer thread**: owns the write connection. Receives batches from the event bus and commits every 50 ms or 500 events. Readers use their own WAL connections.
+- **Store writer thread**: owns the write connection (`WAL`, `synchronous=NORMAL`). Receives batches from the event bus, commits every 50 ms or 500 events, and runs periodic passive WAL checkpoints. Readers open short-lived WAL read transactions (never held across UI ticks or idle `tail` waits) so WAL files stay bounded.
 - **Lua hook thread**: owns one Lua state strictly for fast, synchronous proxy hooks (no network I/O). The engine sends a hook call and awaits a oneshot reply with a deadline.
@@ -445,6 +445,6 @@
 - Project lookup: `--project <dir>`, else the nearest `.teapot/` walking up from the working directory, else a default scratch project under `~/.local/share/teapot/projects/default`. `teapot projects init` creates one here.
-- Single source of truth: `config.toml` owns declarative, non-secret configuration (`scope`, `rules`, `hosts`, `pass` path and policy, rates, browser settings) and is updated atomically by CLI/TUI commands. `project.db` owns runtime and sensitive state: `flows`, `messages`, `blobs` (small bodies inline, deduplicated by hash), `ws_messages`, `findings`, `leads`, `sessions` (live cookies, headers, CSRF tokens), `clearances`, `sitemap_nodes`, `params`, `api_specs`, `jobs` (crawl, scan, fuzz runs, with config snapshots), `baselines`, `events` (audit log of commands run, each with the pass ID and digest in force).
+- Single source of truth: `config.toml` owns declarative, non-secret configuration (`scope`, `rules`, `hosts`, `pass` path and policy, rates, browser settings) and is updated atomically by CLI/TUI commands. `project.db` owns runtime and sensitive state: `flows` (with indexed hot-filter columns: method, host, port, path, status, content-type, sizes, duration, origin, session, scope/noise flags), `messages` (storing ordered raw headers compactly rather than a per-header table), `blobs` (small bodies inline, deduplicated by BLAKE3 hash), `ws_messages`, `findings`, `leads`, `sessions` (live cookies, headers, CSRF tokens), `clearances`, `sitemap_nodes`, `params`, `api_specs`, `jobs` (crawl, scan, fuzz runs, with config snapshots), `baselines`, `events` (audit log of commands run, each with the pass ID and digest in force).
 - Macros are also written as TOML under `.teapot/macros/` so they can be read, edited and committed.
-- FTS5 index over URLs, header text and decoded text bodies up to a size limit.
+- Asynchronous FTS5 indexing decoupled from hot capture commits: `flow_meta_fts` indexes URLs and header text, while `blob_fts` indexes decoded text bodies **once per unique BLAKE3 `blob_hash`** (up to a size limit) so high-volume fuzzing and scanning with repetitive responses avoid FTS write amplification.
 - Raw bodies are stored as received. Decoded views are computed on demand.
```

---

#### [High Impact, Medium Effort] Change #8: Prevent Active Scanner Request Explosion and Timing-Check False Positives

**Current State:**
Section 9.2 defines a scan job as `selected flows × insertion points × active checks, deduplicated by endpoint shape`, with global/per-host rate limits and concurrency. Section 3.3 includes time-based SQL injection and time-based OS command injection, while Section 8.2 exposes `ctx:timing(...)`.

Two classic active-scanner failure modes are missing from the design:
1. **Combinatorial request explosion:** Modern JSON APIs frequently carry 20–50 JSON leaves plus 10 cookies and 8 headers per request. Multiplying `50 endpoints × 40 insertion points × 12 active checks × ~15 payloads` yields **360,000 requests** — exhausting any hallpass `requests` ceiling, tripping WAF rate limits, and running for hours, especially when ambient headers (`User-Agent`, `Referer`) and session cookies are re-tested on every single endpoint.
2. **Timing-check interference & false positives:** Running 5-second sleep probes (`ctx:timing(...)`) concurrently alongside high-concurrency active checks on the same host causes server thread-pool queuing and rate-limiter delays that mimic sleep payloads, producing noisy false positives for time-based SQLi and command injection.

**Proposed Change:**
- **Scan profiles & hard budgets:** Add `--profile light|standard|thorough` (default `standard`) plus mandatory/configurable `--max-requests` and `--max-time` budgets per scan/fuzz/crawl job, and show an estimated request count in `--dry-run` before sending anything.
- **Smart insertion-point scoping:** Test shared ambient headers (`User-Agent`, `X-Forwarded-For`, etc.) and common cookies once per host/auth-context (or only in `thorough` mode) rather than on every endpoint; let users include/exclude insertion-point classes (`--points query,body,path`).
- **Probe-first pre-filtering:** Generalize Section 3.3's reflection pre-check into a lightweight per-insertion-point canary stage (2–3 benign/metacharacter probes measuring reflection, error-sensitivity, and boolean-delta) so heavy check payloads prioritize responsive insertion points in `light`/`standard` profiles.
- **Dedicated per-host serialized timing lane:** Route `ctx:timing(...)` probes through a per-host serialized timing queue (pausing or throttling concurrent heavy scan traffic to that host during verification) and require multi-point correlation (e.g., baseline p95 latency + at least two distinct delay lengths such as 3 s and 6 s, plus a 0 s control probe) before reporting a time-based finding.

**Rationale:**
Scanner trustworthiness is what separates a useful tool from noisy alert fatigue (especially when AI agents act on findings!). Combining `--dry-run` request estimates, hard request budgets, ambient-point deduplication, and correlated timing verification directly protects both target stability and hallpass request ceilings.

**Benefits:**
- Reduces typical scan request volume by 5×–10× with minimal loss of vulnerability coverage.
- Prevents an agent calling `teapot scan start` from accidentally burning an entire engagement's hallpass `requests` ceiling in one command.
- Eliminates most time-based SQLi / command-injection false positives caused by self-inflicted concurrency jitter.

**Trade-offs:**
- Serialized per-host timing verification slows down the final confirmation of suspected time-based issues by a few seconds per suspect (only triggered when an initial probe actually delays, so negligible overall cost).
- `light`/`standard` pre-filtering can miss rare blind-only issues on silent parameters (mitigated by `thorough` mode and OOB checks in M7).

**Implementation Notes:**
- In `teapot-core`, tag each extracted insertion point with a `scope_class` (`endpoint_specific` vs. `ambient_header` / `ambient_cookie`) so the scan planner can deduplicate ambient points automatically.
- Expose `estimated_requests` and `hallpass_remaining` in `teapot scan start --dry-run --json` so both humans and agents can check budget impact before launching a scan.
- Add a testbed fixture in M5 with artificial random 100–400 ms jitter plus a true sleep-vulnerable endpoint to validate `ctx:timing(...)` false-positive resistance.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -518,3 +518,3 @@
 teapot crawl start <url>|status|stop
-teapot scan start [filter|url]           --passive, --active, --checks, --rate
+teapot scan start [filter|url]           --passive, --active, --checks, --profile, --rate, --max-requests, --max-time
 teapot scan status|stop
@@ -651,5 +651,8 @@
 - **Insertion points** come from `teapot-core`: query and form parameters, JSON and XML leaves, multipart parts, cookies, selected headers, path segments, and nested values (for example JSON inside base64 inside a cookie).
-- **Scan job**: selected flows × insertion points × active checks, deduplicated by endpoint shape. Global and per-host rate limits and concurrency. Pause, resume, stop. Progress and results persisted in `jobs`.
+- **Scan job**: selected flows × insertion points × active checks, deduplicated by endpoint shape, with intensity profiles (`light`, `standard`, `thorough`) and hard `--max-requests` / `--max-time` budgets. Ambient headers and common cookies are tested once per host/auth-context in `light`/`standard` profiles rather than repeated on every endpoint, and a lightweight canary pre-probe stage (reflection, syntax-error, and differential sensitivity) prunes unresponsive points before running full payload suites. `--dry-run` reports the estimated request count alongside remaining hallpass budget. Global and per-host rate limits and concurrency; pause, resume, stop; progress and results persisted in `jobs`.
+- **Timing verification (`ctx:timing`)**: time-based checks (SQLi, OS command injection) execute confirmation probes on a per-host serialized timing lane (pausing concurrent scan traffic to that host briefly) and require multi-delay correlation against the host's baseline p95 latency (e.g., 0 s control, short delay, and longer delay) before reporting a finding.
 - **Findings** carry check ID, severity, confidence, the evidence flows, the insertion point, a description and remediation text. Duplicates across endpoints are grouped.
```

---

#### [Medium Impact, Low Effort] Change #9: Reconcile CLI Contract Gaps (Exit Codes, Missing Commands, Filter Flag Collisions, Destructive Levels)

**Current State:**
Section 7 references `.agents/edict/design/cli-conventions.md` (`exit codes 0 / 1 / 2`, three destructive-action protection levels), but introduces several inconsistencies:
1. **Exit code collision:** Exit `1` is used simultaneously for CLI usage errors (per `cli-conventions.md`), scope/pass refusals (line 552), AND CI `--fail-on` findings (line 551). Automated pipelines and agents cannot distinguish "found a critical vulnerability" from "bad flag syntax" or "pass expired".
2. **Command-map drift & namespace collision:** Five commands/flags used elsewhere in the plan are missing from Section 7.1 (`teapot scripts trust`, `teapot macros create`, `teapot doctor --target <url>`, global `--pass <file>`, and `--enforce` / `--no-enforce`). Worse, Section 10.4 invokes `teapot api pipe` for SSH control-socket tunneling, colliding with the OpenAPI/GraphQL `teapot api import|infer|diff` noun!
3. **Filter negation collides with `clap`:** Section 6.4 allows `-a` for negation (e.g., `teapot flows list -host:cdn.example.com`). As a positional argument, `clap` parses leading `-` as short flags and rejects the command.
4. **Unmapped destructive levels:** `cli-conventions.md` defines Level 1 (reversible), Level 2 (`--yes` required), and Level 3 (human TTY-only confirmation phrase), yet `plan.md` does not classify high-risk commands (`ca regenerate`, `ca export --with-key`, `projects remove`, `flows delete`, `smuggle probe --confirm`, `scripts trust`, `pass detach`).

**Proposed Change:**
- Define an explicit, non-overlapping exit-code table in Section 7: `0` success, `1` CLI usage/input error, `2` system/I/O/runtime error, `3` policy/CI gate failed (findings at/above `--fail-on` or incomplete baseline comparison), `4` scope or hallpass refusal.
- Add all missing commands/flags to Section 7.1 and rename `teapot api pipe` to `teapot engine pipe` (hidden/internal control transport) so `teapot api` stays purely about API specs.
- Add `-q, --filter <expr>` alongside positional filter arguments and standardize `not <expr>` as the canonical CLI negation syntax (keeping `-<expr>` supported in the TUI filter bar and inside quoted `--filter` values).
- Explicitly classify destructive operations per `cli-conventions.md` Levels 2 and 3.

**Rationale:**
The CLI is teapot's primary contract for AI agents and CI pipelines. Fixing command-map drift, exit-code overloading, and flag-parsing traps in the plan prevents breaking changes after M1–M2 snapshot tests lock down the CLI surface.

**Benefits:**
- CI scripts and agents can reliably branch on exit codes without brittle stderr parsing.
- Agents never hit confusing `clap` flag errors when negating filter predicates.
- Clean noun separation between `teapot api` (API specs) and `teapot engine pipe` (SSH remote attach).
- Consistent destructive-operation guardrails matching `cli-conventions.md`.

**Trade-offs:**
- Adds two project-specific exit codes (`3` and `4`) beyond `cli-conventions.md`'s base `0`/`1`/`2` (explicitly documented in Section 7 and `--help`, which `cli-conventions.md` encourages for domain semantics).

**Implementation Notes:**
- Enforce the exit-code enum in the top-level `teapot` binary crate (`ExitCode::Ok = 0`, `Usage = 1`, `System = 2`, `GateFailed = 3`, `PolicyRefused = 4`) and snapshot-test it.
- Keep `teapot engine pipe` hidden from top-level `--help` (or clearly grouped under `proxy`/`engine`) since only `--remote` calls it directly.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -416,5 +416,5 @@
 is:intercepted  is:replay  has:finding  tag:todo  session:admin  in:scope
 a b        AND                 a or b      OR          -a  /  not a      NOT        ( )
 ```
 
-- Compiles to a predicate over a flow, and where possible to SQL so history queries stay fast. Body search uses the FTS index.
+- Compiles to a predicate over a flow, and where possible to SQL so history queries stay fast. Body search uses the FTS index. On the CLI, `not <term>` is the canonical negation form (and `-q/--filter '<expr>'` or `--` accepts leading `-` negation cleanly without colliding with `clap` flag parsing).
@@ -458,4 +458,7 @@
-Follows the repository's CLI conventions (`.agents/edict/design/cli-conventions.md`): noun then verb, three output formats, object envelope with `advice`, exit codes 0 / 1 / 2, errors on stderr with a fix, `--dry-run` on mutations, `--yes` on destructive ones.
+Follows the repository's CLI conventions (`.agents/edict/design/cli-conventions.md`): noun then verb, three output formats, object envelope with `advice`, errors on stderr with a fix, `--dry-run` on mutations, and tiered destructive protections:
+- **Exit codes:** `0` success, `1` usage/input error, `2` system/runtime error, `3` CI/policy gate failed (findings at/above `--fail-on` or incomplete/incompatible baseline), `4` scope or hallpass refusal.
+- **Destructive levels:** Level 2 (`--yes` required in non-interactive mode): `flows delete`, `flows minimise` (non-GET/HEAD), `projects remove`, `ca regenerate`, `pass detach` (when not policy-locked). Level 3 (interactive TTY confirmation phrase, no `--yes` bypass): `ca export --with-key`, `smuggle probe --confirm`, `scripts trust` (in unfamiliar projects).
 
 One deliberate difference: you asked for `--json` everywhere, so `--json` is a documented flag on every command (equal to `--format json`), not a hidden alias.
@@ -472,3 +475,4 @@
 teapot proxy start|stop|status           run the engine headless; --listen, --mode, --detach
 teapot proxy qr                          QR code for phone setup
+teapot engine pipe                       internal stdio-to-control-socket bridge (used by --remote)
 teapot pass attach <file>|show|detach    hallpass pass for this project
@@ -482,3 +486,3 @@
-teapot flows list [filter]               history; --limit, --sort, --fields
+teapot flows list [filter]               history; -q/--filter, --limit, --sort, --fields
 teapot flows show <id>                   --part request|response|headers|body, --raw, --decoded
@@ -510,3 +514,3 @@
-teapot macros record|stop|list|show|run|check|remove
+teapot macros record|stop|create|list|show|run|check|remove
 teapot token decode|edit|sign|crack|attack   JWT now; SAML in M7
@@ -532,9 +536,9 @@
-teapot scripts list|new|check|run|reload
+teapot scripts list|new|check|run|reload|trust
 teapot lua eval '<code>'
 teapot decode|encode <text>              auto-detects on decode; --as base64|url|hex|html|jwt
 
 teapot projects init|list|show|remove
 teapot config list|get|set|unset|path
-teapot doctor [--fix]
+teapot doctor [--fix] [--target <url>]
 teapot version
 ```
 
-Global flags: `--project`, `--remote <user@host>` (10.4), `--format text|pretty|json`, `--json`, `--no-color`, `--quiet`, `--yes`, `--dry-run`.
+Global flags: `--project`, `--pass <file>`, `--enforce`, `--no-enforce`, `--lock-policy`, `--remote <user@host>` (10.4), `--format text|pretty|json`, `--json`, `--no-color`, `--quiet`, `--yes`, `--dry-run`.
@@ -975,3 +979,3 @@
 
-**Remote attach.** `teapot --remote user@jumpbox` (TUI or any CLI command) runs `ssh user@jumpbox teapot api pipe` and speaks the control protocol over that process's standard input and output. `api pipe` is a small command that connects its two ends to the engine's Unix socket. Authentication and encryption are SSH's; teapot opens no network control port, which keeps the rule in section 13. The engine, the pass and the egress address all stay on the jump box, which is where an engagement usually requires them to be.
+**Remote attach.** `teapot --remote user@jumpbox` (TUI or any CLI command) runs `ssh user@jumpbox teapot engine pipe` and speaks the control protocol over that process's standard input and output. `engine pipe` is a small command that connects its two ends to the engine's Unix socket. Authentication and encryption are SSH's; teapot opens no network control port, which keeps the rule in section 13. The engine, the pass and the egress address all stay on the jump box, which is where an engagement usually requires them to be.
```

---

#### [Medium Impact, Low Effort] Change #10: Add Quantitative M0 Spike Gates, Schedule `teapot-testbed` & Dependencies, and Trim v1 Scope Explicitly

**Current State:**
Section 11 has three execution-planning weaknesses:
1. **Unquantified M0 spike criteria:** Spikes 1–5 say "Measure throughput", "measure latency and CPU", "measure per-call overhead", and "Exit: go or no-go on each library" without specifying what numbers pass or fail. Without pre-declared thresholds, spikes cannot objectively trigger fallback to Option B/C in Section 1.2 or catch performance regressions early.
2. **Unscheduled prerequisites:** `teapot-testbed` is required by the M4 and M5 exit gates (and reused by `teapot demo` in M6), yet no milestone schedules building it. Section 5.3 also classifies the YAML parser (needed for OpenAPI import in M4) and `ring` RSA/ECDSA signing (needed for the JWT workbench in M5) as "Later features", leaving unchosen dependencies inside v1 milestones.
3. **Overloaded v1 scope:** M4–M6 currently bundle six independent, non-foundational features (`api import/infer/diff`, `params discover`, `token` JWT workbench, `runs` baselines, `--remote`, `proxy qr`) that Section 11 itself admits (line 1054) can move to M7 without breaking anything else. Leaving them in v1 risks delaying first release by months or shipping shallow implementations.

**Proposed Change:**
- **Pre-commit quantitative M0 spike pass/fail gates:**
  - Spike 1 (`asupersync` TLS MITM): >= 2× mitmproxy throughput (or >= 1,000 req/s loopback TLS MITM) with real reactor confirmed active and zero leaked sockets/tasks across 10,000 requests.
  - Spike 2 (`ftui =0.7.0` bridge): p95 input-to-paint latency <= 50 ms and <= 15% single-core CPU at 5,000 events/s (and bounded memory under a stalled UI), else switch to Option B (`seal`-style lower-layer loop).
  - Spike 3 (`mlua` hook + worker pool): <= 200 µs p95 synchronous hook round trip, and 0 ms hook blocking while 50 active-check coroutines await 2 s responses.
  - Spike 4 (`asupersync` lab runtime): deterministic replay of TLS MITM + fault-injection reset/stall test across 100 seeds.
  - Spike 5 (`playpen`): zero dropped packets on clean pinned proxy + Chromium run, non-zero named drop on stray request, host client connects to `--expose`d control socket, and Chromium sandbox behavior documented.
- **Explicitly schedule `teapot-testbed` incrementally** (M1: basic HTTP/TLS/WebSocket/streaming echo; M4: auth, SPA, planted IDOR, rotating-token checkout; M5: planted OWASP vulns + clean control pages + one-time coupon race) and lock dependency choices before the milestone that consumes them.
- **Actively move the six self-contained features into a new M6.5 ("Power-user & CI pack", post-v1)** rather than leaving them as a "maybe trim later" footnote, so M6 delivers a focused, rock-solid v1 release (capture, TUI/CLI manipulation, Lua, sessions/authz/macros, crawlers, scanner/fuzzer/leads/minimiser/race, HTTP/2, bot protection, hallpass/playpen, and `teapot demo`).

**Rationale:**
Pre-committed numeric gates turn M0 from exploratory coding into genuine risk retirement. Pulling `teapot-testbed` into M1/M4/M5 removes a hidden schedule dependency, and formally splitting the six standalone features into M6.5 cuts v1 time-to-release substantially while preserving every core architectural pillar.

**Benefits:**
- Objective go/no-go decisions at the end of M0 (especially on `ftui =0.7.0` vs. lower-layer crates).
- `teapot-testbed` is built alongside the engine so every milestone has end-to-end tests instead of scrambling in M4/M5.
- Faster, higher-quality v1 release with zero architectural compromises.

**Trade-offs:**
- Users wanting OpenAPI diff, Param Miner, JWT cracking, CI baselines, `--remote`, or `proxy qr` receive them in v1.1 (M6.5) rather than v1.0 (any one of them can still be pulled forward if a specific engagement demands it).

**Implementation Notes:**
- Record M0 benchmark methodology and hardware details in `notes/m0-spikes.md` so future performance passes in M6 have a baseline.
- Update Section 3.2's "v1" column to mark the six moved features as `M6.5` for consistency.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -333,3 +333,3 @@
 | Misc | `serde`, `serde_json`, `url`, `regex`, `publicsuffix`, `blake3`, `toml` | |
-| Later features | A QR encoder (M6); a YAML parser for Nuclei templates and OpenAPI (`serde_yaml` is unmaintained, so the choice is made when needed); RSA and ECDSA signing for the JWT workbench (`ring` is already in the tree through rustls) | Not yet chosen or compile-tested |
+| Post-v1 features (M6.5/M7) | A QR encoder (`qrcode`, M6.5); a maintained YAML parser for OpenAPI and Nuclei templates (e.g., `serde_saphyr` or `yaml-rust2`, chosen before M6.5); RSA and ECDSA signing for the JWT workbench (`ring`, already in the tree through rustls, M6.5) | Chosen and compile-tested when their milestone starts |
 | Tests | `insta`, `proptest`, `cargo-fuzz` | |
@@ -986,8 +986,8 @@
 - Workspace, `justfile` with `check` (fmt, clippy, test) and `install`, CI on stable.
-- Spike 1: asupersync on stable. Accept a `CONNECT`, mint a certificate, terminate TLS, forward one request upstream over TLS, relay the response. Measure throughput against mitmproxy.
-- Spike 2: frankentui `=0.7.0` on stable. Confirm the widget inventory and the `Subscription` bridge against the 0.7.0 API. A list fed by the bridge at 5,000 events per second; measure latency and CPU. If it falls short, repeat with the seal approach (own loop on the lower-layer crates).
-- Spike 3: `mlua` hook VM round trip from an asupersync task plus a worker VM running 50 concurrent coroutine-yielding `ctx:send` active checks while proxy hooks run; measure per-call hook overhead and verify zero hook stalling during simulated 2 s check delays.
-- Spike 4: the same proxy path under asupersync's lab runtime with virtual TCP, to confirm deterministic tests are practical.
-- Spike 5: playpen. Under `playpen run --pass`, with a local pass: the spike-1 proxy reaches a pinned name through the system resolver; a client on the host connects to a control socket the sandboxed process created in an `--expose`d directory; Chromium starts headless and headed (`--display`) through the proxy; playpen reports zero drops for a clean run and names the destination for a deliberate stray request.
-- Exit: go or no-go on each library, recorded in `notes/`.
+- Spike 1: asupersync on stable. Accept a `CONNECT`, mint a certificate, terminate TLS, forward one request upstream over TLS, relay the response. **Pass gate:** real reactor active, >= 1,000 req/s (and >= 2× mitmproxy) on loopback TLS MITM, zero leaked connections/tasks across 10,000 requests.
+- Spike 2: frankentui `=0.7.0` on stable. Confirm the widget inventory and the `Subscription` bridge against the 0.7.0 API. Feed a list at 5,000 events/s (including a stalled-UI burst). **Pass gate:** p95 input-to-paint <= 50 ms, <= 15% single-core CPU, bounded memory. If it falls short, repeat with Option B (seal lower-layer loop).
+- Spike 3: `mlua` hook VM round trip from an asupersync task plus a worker VM running 50 concurrent coroutine-yielding `ctx:send` active checks while proxy hooks run. **Pass gate:** <= 200 µs p95 hook round trip, 0 ms hook stall during simulated 2 s check delays.
+- Spike 4: the same proxy path under asupersync's lab runtime with virtual TCP and fault injection (resets, stalls). **Pass gate:** 100% deterministic across 100 seeds.
+- Spike 5: playpen. Under `playpen run --pass`, with a local pass: the spike-1 proxy reaches a pinned name through the system resolver; a client on the host connects to a control socket in an `--expose`d directory; Chromium starts headless and headed (`--display`) through the proxy. **Pass gate:** zero dropped packets on a clean run, named drop on a deliberate stray request, verified host-to-sandbox socket connectivity, and Chromium sandbox compatibility recorded.
+- Exit: go or no-go on each library against the pass gates above, recorded in `notes/m0-spikes.md`.
@@ -1000,4 +1000,5 @@
 - `proxy`, `flows list|show|tail|export`, `browser`, `run`, `ca`, `doctor`, `config`, `guide`, `schema`.
 - Filter language (parser, predicate, SQL compilation).
+- `teapot-testbed` skeleton (HTTP/1, TLS, SSE streaming, chunked, WebSocket echo endpoints) for integration tests.
 - Exit: browse a real site through `teapot browser`; an agent can list, read and export what happened.
@@ -1022,6 +1023,6 @@
 - HTTP crawler, then browser crawler. Site map and parameter inventory. Sitemap and Sessions views.
-- API import, inference and diff.
 - Reverse and upstream modes.
 - Challenge detection and tagging (needed before any job can trust a response).
+- `teapot-testbed` additions: authenticated area, single-page app section, planted IDOR, rotating-token checkout sequence.
 - Exit: crawl the testbed while authenticated, including its single-page section, whose API endpoints only the browser crawl can reach; `authz compare` finds its planted IDOR; the testbed's checkout macro replays with a rotating token and passes `macros check`.
@@ -1032,5 +1033,6 @@
 - Leads: rule API, bundled rules, ranking, Leads view.
-- Minimiser and `findings repro`. `flows race` (HTTP/1). `params discover`. JWT workbench.
+- Minimiser and `findings repro`. `flows race` (HTTP/1).
 - `--macro` on `fuzz` and `scan`.
+- `teapot-testbed` additions: catalogued OWASP vulnerability fixtures, clean control pages, and one-time coupon race endpoint.
 - Exit: `teapot scan start --wait` against the testbed finds every planted issue with no false positives on its clean pages; each finding's reproduction passes `--verify`; `flows race` finds the testbed's one-time coupon race.
@@ -1040,7 +1042,13 @@
 - `impersonate` backend, automatic clearance capture through the browser driver, `doctor --target`.
-- `teapot demo` and its tour. `--remote`. `proxy qr`. `runs` baselines and `--fail-on new`.
+- `teapot demo` and its tour.
 - Performance pass. Packaging (binaries, with the licence rider). Documentation.
 - Exit: first release.
 
-**M7. Advanced attacks and ecosystem.** After the first release, in this order unless you say otherwise.
+**M6.5. Power-user & CI pack (v1.1).** Self-contained features deferred from v1 so the first release ships focused and hardened:
+
+- API import, inference and diff (OpenAPI, Postman, GraphQL).
+- Hidden parameter discovery (`params discover`).
+- JWT workbench (`token`).
+- CI run baselines and diffing (`runs`, `--baseline`, `--fail-on new`).
+- Remote attach (`--remote`, `engine pipe`) and mobile setup (`proxy qr`).
+
+**M7. Advanced attacks and ecosystem.** After M6.5, in this order unless you say otherwise.
@@ -1053,3 +1061,2 @@
 Later still: deeper browser-crawl state exploration, server-side replay, automatic certificates and SMTP for the interaction server.
-
-The first release grew with this revision. If it needs trimming, the items that can move from M4 to M6 into M7 without anything else depending on them are: API import and inference, `params discover`, the JWT workbench, `runs`, `--remote` and `proxy qr`. Macros, leads, the minimiser and the hallpass gate should stay, because other features are built on them.
```

---

#### [Medium Impact, Low Effort] Change #11: Add Structured Observability, Runtime Health Metrics, and Operational Diagnostics

**Current State:**
Section 10.3 mentions that "All engine logging goes to a file and an in-app log view", and Section 12 mentions that `doctor` and startup should assert `asupersync`'s real reactor is active. Beyond that, the plan does not specify structured logging, log rotation/caps, live engine health telemetry, or a concrete `teapot doctor` diagnostic checklist.

**Proposed Change:**
- Specify structured logging (`tracing` with configurable level via `TEAPOT_LOG` / `config`, written to a size-capped rotating log file under `$XDG_STATE_HOME/teapot/` or `.teapot/engine.log` and streamed to the TUI Logs/Scripts view; never writing to stdout/stderr while TUI owns the terminal).
- Expose live runtime health counters in `teapot proxy status --json` (and an engine health overlay/footer indicator): active client connections, open upstream pool sockets, store writer queue depth & commit lag, FTS indexing backlog, Lua hook p95 latency, active jobs, disk/blob usage, hallpass remaining budget/window, and last `playpen` drop count.
- Define a concrete `teapot doctor` checklist: `asupersync` native reactor verification (detecting silent timer-polling fallback), CA certificate validity/expiry & `0600` key permissions, SQLite WAL/integrity check, Chromium discovery & version, `playpen doctor --format json` status, and (with `--target <url>`) bot-protection & TLS compatibility diagnostics.

**Rationale:**
A long-running intercepting proxy driving scans, headless browsers, SQLite writers, Lua VMs, and `playpen` namespaces has many moving parts. Without live queue/latency/reactor telemetry and rotating structured logs, diagnosing a slow browse session, stalled writer, or unexpected block becomes guesswork — especially for an agent troubleshooting via CLI.

**Benefits:**
- Operators and agents can diagnose slowdowns, queue saturation, reactor fallback, or pass/playpen blocks with one `teapot proxy status --json` or `teapot doctor` call.
- Bounded rotating logs prevent debug-level logging from filling disks during long scans.
- Catches `asupersync` timer-polling fallback immediately instead of silently degrading proxy latency.

**Trade-offs:**
- Adds `tracing` + `tracing-subscriber` (small, mature, standard Rust dependencies) to the workspace tree.

**Implementation Notes:**
- Keep runtime counters as lock-free `AtomicU64` / small fixed ring buffers on `EngineMetrics` so reading `proxy status` never contends with hot-path connection tasks.
- Ensure log messages redact `Authorization`, `Cookie`, `Set-Cookie`, and `Proxy-Authorization` values automatically.

**Git-Diff:**
```diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -333,3 +333,3 @@
-| Misc | `serde`, `serde_json`, `url`, `regex`, `publicsuffix`, `blake3`, `toml` | |
+| Misc | `serde`, `serde_json`, `url`, `regex`, `publicsuffix`, `blake3`, `toml`, `tracing`, `tracing-subscriber` | Structured logging with secret redaction |
 | Post-v1 features (M6.5/M7) | A QR encoder (`qrcode`, M6.5); a maintained YAML parser for OpenAPI and Nuclei templates (e.g., `serde_saphyr` or `yaml-rust2`, chosen before M6.5); RSA and ECDSA signing for the JWT workbench (`ring`, already in the tree through rustls, M6.5) | Chosen and compile-tested when their milestone starts |
@@ -968,4 +968,4 @@
 - Flow details and bodies are fetched on demand through `Cmd::task`.
-- All engine logging goes to a file and an in-app log view. Nothing else may write to the terminal (frankentui's one-writer rule).
+- All engine logging uses structured `tracing` events written to a size-capped rotating log file (headers/cookies redacted) and streamed to an in-app log view. Nothing else may write to the terminal (frankentui's one-writer rule). `teapot proxy status --json` exposes live lock-free health counters (active connections, upstream pool size, writer queue depth and lag, FTS backlog, Lua hook p95 latency, blob disk usage, hallpass remaining budget/window, and playpen drop count), and `teapot doctor` verifies the native `asupersync` reactor, CA expiry and `0600` key permissions, SQLite integrity, Chromium availability, and `playpen doctor`.
 - Alt-screen mode only. Inline mode has known scrollback bugs upstream.
```

---
