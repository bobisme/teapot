# Teapot implementation plan review

## Executive summary

The shared command registry, byte-preserving capture model and offline history make a coherent first workflow. The plan also distinguishes a dependency that compiled from a proxy path that still needs an end-to-end spike. Keep those distinctions in the release criteria.

Two decisions affect the first working proxy. A framing error currently converts inspected HTTP into a raw tunnel, and M2 introduces changes to outbound traffic before M3 defines scope. Resolve those before M1 and M2 respectively. The remaining proposals cover release commitments, capture privacy and durability, extension behavior, concurrency and trustworthy CLI results.

This review covers all 15 sections at `4fa5a6c`. The checkout contains a scaffold. The tests and performance measurements below are proposed acceptance criteria. The diffs target `notes/plan.md` and apply in the order shown.

## Proposed changes

### 1. Keep ambiguous HTTP messages out of the forwarding path

**Priority**  High impact · high effort

**Current state**

Sections 1.3 and 6.2 give the capture parser and the forwarding decision the same tolerance. Losing the message boundary turns an inspected connection into a raw relay. That also makes the recorded flow boundary unreliable.

**Proposed change**

Keep the original bytes as evidence. Require one valid interpretation of the header and body framing before forwarding the header, and discard a connection whose body ends incorrectly.

**Rationale**

Once the next byte could belong to a different message, teapot cannot reliably assign it to a flow, a destination decision or a user. [RFC 9112 §6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)

**Benefits**

A user can inspect the anomaly, the next client gets a clean connection, and ordinary streaming still works.

**Trade-offs**

Some nonconforming traffic will end locally. A streaming proxy can discover a truncated body only after earlier chunks have already crossed the connection.

**Implementation notes**

Use a fixture peer that records bytes and connection identity. Separate header rejection before forwarding from a mid-body failure after forwarding begins.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -64,3 +64,3 @@
 
-- Write our own small HTTP/1 codec (sans-io, byte-preserving, lenient on read, exact on write). This is also what later makes request-smuggling tests possible.
+- Build a sans-io HTTP/1 codec that retains original bytes for inspection. Forward ordinary messages under RFC 9112 framing rules.
 - Version 1 negotiates `http/1.1` only (ALPN) on both sides, as mitmproxy did for years. Nearly every site still works.
@@ -372,4 +372,4 @@
 
-- **Read side** is lenient: bare LF, whitespace before the colon, obsolete line folding, duplicate or conflicting length headers, invalid characters. Each oddity is recorded as an anomaly on the flow rather than rejected. When a message cannot be framed at all, the connection switches to raw relay and the flow is marked `malformed`.
-- **Write side** is exact: an unedited message is forwarded byte for byte. An edited message is re-serialised from the header list, with `Content-Length` fixed up unless the user turns that off (needed for smuggling tests).
+- Capture ordered header bytes and parser anomalies within fixed limits. Reject ambiguous or invalid framing in the header before forwarding it. Return 400 for an invalid request or 502 for an invalid upstream response if a response can still be sent. Close affected connections. A parse error never initiates a tunnel.
+- Write a valid next-hop message, including required proxy header transformations. Record the resulting bytes. If a streaming body later proves incomplete or invalid, mark the flow incomplete, close the affected streams and exclude those connections from reuse. Reserve tunnelling for an explicit, permitted protocol transition.
 - Handles `CONNECT`, `Upgrade` (hands the stream to the WebSocket relay or a raw tunnel), `100-continue`, chunked bodies with trailers, and pipelining.
````

### 2. Establish traffic scope and provenance before M2 can send

**Priority**  High impact · low effort to reschedule

**Current state**

M2 ships edits and manual sends. M3 introduces scope. Section 9.5 exempts ordinary browser relay, while section 6.5 lets rules, credentials and an intercept editor modify that same traffic. Section 14 also expects silence for mixed DNS answers that section 9.5 explicitly accepts.

**Proposed change**

Move confirmed scope into M2, distinguish an unmodified user relay from tool-directed traffic, and specify positive and negative cases at the sending boundary.

**Rationale**

A suggested wildcard, an approved address and an operator-approved origin answer different questions. Treating an edited request as ordinary relay would discard the protections precisely when the tool changes the user's request. The inspected hallpass checkout at `28b388b` defines `Destination.hostname` as informational (`src/pass.rs`, lines 78–90).

**Benefits**

CLI and TUI enforce the same decision. The test suite can distinguish a valid mixed DNS result from a forbidden fallback.

**Trade-offs**

Some edits pause until the operator confirms the destination. Restrictions on names still depend on the attached policy's capabilities.

**Implementation notes**

Keep origin as immutable engine context through edits and retries. At final dispatch check destination and current policy even for reused sockets. Show the reason for a refusal. The mixed-answer positive case assumes every other condition permits the send.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -254,3 +254,3 @@
 
-- **Scope guess.** The first site you browse becomes a suggested scope ("Scope set to `*.example.com`. Undo: `teapot scope clear`").
+- **Scope guess.** Show the exact origin as a proposal. Only an explicit scope command or TUI confirmation activates it. Subdomains require a separate choice.
 - **Noise hiding.** Browser background traffic, telemetry, fonts and static assets are captured but hidden by default. One key toggles them. The status bar shows how many are hidden.
@@ -431,3 +431,3 @@
 
-A stage may edit the message, answer it locally, drop it, or tag it. Every edit is recorded so the flow shows both what the client sent and what went upstream.
+A stage may edit the message, answer it locally, drop it, or tag it. Record what the client sent and what went upstream. Only an untouched request from a manual client qualifies for the relay exemption. Any destination, credential or content modification, or an engine-directed browser request, requires the originated-traffic policy on the final request before sending. If provenance cannot be distinguished, use the stricter policy.
 
@@ -1007,3 +1007,3 @@
 - `flows replay`, `requests send`, `flows diff`, `intercept`, `rules`, `decode`/`encode`.
-- Pass window, revocation watch and `requests` spending for originated traffic. `teapot stop`. Pass line in the header.
+- Confirmed host and path scope, pass window, revocation watch and request spending precede the first tool-directed send or edited relay. Include `teapot stop` and the pass line in the header.
 - Request editor and intercept editor in the TUI. Attached mode.
@@ -1014,3 +1014,3 @@
 - Lua host, hooks, flow objects, `t.command`, `t.http`, script loading and reload, `scripts` commands.
-- Scope, with suggestion. Noise classification.
+- Scope suggestions and noise classification build on the explicit scope controls from M2.
 - Exit: the example script in 8.1 works; a Lua-defined command appears in the CLI and the palette.
@@ -1119,3 +1119,3 @@
 - **Lua:** each bundled check has a test against testbed fixtures.
-- **Pass gate:** lab-runtime tests with a virtual resolver: an unlisted address, a name that resolves to one listed and one unlisted address, a name whose answer changes between requests, an IPv4-mapped address, a name with no allowed address (must fail, not fall back), a `Host` header or server name not on a destination's name list, a server name and `Host` that differ, a pooled connection asked to carry a different name, a redirect off the pass, expiry and revocation mid-job, a ceiling reached mid-block, an unreadable pass. Each must send nothing. hallpass's injected clock makes the window cases deterministic.
+- **Pass gate:** use a virtual resolver, clock and byte-counting peer. With mixed DNS answers and an otherwise permitted request, only the permitted peer receives bytes. With no valid address, a refused authority, unreadable pass or exhausted budget, no peer receives request bytes. Cover mapped IPv4, changed DNS answers, pooled sockets, redirects, edits and retries. For expiry, stop or revocation during a job, distinguish bytes already sent from new dispatches after the engine observes the stop. Exercise both `pass.relay` settings with manual and engine-directed traffic.
 - **Testbed additions:** a multi-step checkout with a rotating token (macros), a one-time coupon (race), a hidden debug parameter (`params discover`), a JWT endpoint with a weak secret, an undocumented endpoint beside an OpenAPI file (`api diff`).
````

### 3. Record dependency decisions and give the first release one meaning

**Priority**  High impact · low effort

**Current state**

Sections 1.1 and 5.2 disagree about where the rider-bearing runtime is used. The crate table also lists the API server, testbed and later interaction server. Section 3 labels three M6 features “later”, yet section 11 makes M6 the first release. No decision is recorded for either issue.

**Proposed change**

Make the owner decision a prerequisite for the affected M0 spikes. Keep the proposed M6 release milestone, distinguish the earlier capture preview, and label M6 features consistently.

**Rationale**

The inspected checkout contains a dependency-free Cargo manifest and a placeholder `main`. The team can still choose its dependencies and release contract without migrating an implementation. Crate boundaries alone do not resolve the owner’s distribution question.

**Benefits**

Builders know which work can start. Users can tell what the HTTP/1 preview supports and which capabilities to expect from the first packaged release.

**Trade-offs**

The owner still has to decide on the rider and on how much belongs in v1. Keeping M6 as v1 preserves the larger release commitment.

**Implementation notes**

This is a proposed planning choice. Review the default and packaged feature graphs separately and record the pinned revisions, enabled features, packaging notices and the owner's chosen distribution route. Keep the documented alternative TUI available if the decision changes.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -26,3 +26,3 @@
 
-**Recommendation:** you decide whether this is acceptable; it does not block the design. The plan limits the exposure either way: protocol logic, storage, the filter language and the checks are runtime-free crates (section 5), so the two libraries stay behind `teapot-engine` and `teapot-tui`.
+**Decision before affected M0 spikes.** The owner records whether the selected dependencies are acceptable for the planned development and distribution, or selects alternatives. List the approved versions, features, uses and packaging terms. Runtime-independent design work can proceed while the decision is open.
 
@@ -65,3 +65,3 @@
 - Build a sans-io HTTP/1 codec that retains original bytes for inspection. Forward ordinary messages under RFC 9112 framing rules.
-- Version 1 negotiates `http/1.1` only (ALPN) on both sides, as mitmproxy did for years. Nearly every site still works.
+- The M1–M2 capture preview negotiates `http/1.1` on both sides. Section 11 places the first packaged release after M6.
 - Add HTTP/2 in milestone 6 on top of asupersync's sans-io `h2::Connection`.
@@ -137,3 +137,3 @@
 | Upstream proxy chaining | yes | `--mode upstream:http://corp:3128` |
-| SOCKS5 mode | later (M6) | |
+| SOCKS5 mode | yes (M6) | Outside the capture preview |
 | Transparent, WireGuard, local capture | no | |
@@ -141,5 +141,5 @@
 | HTTP/1.1 | yes | Own codec |
-| HTTP/2 | later (M6) | Section 1.3 |
+| HTTP/2 | yes (M6) | Native support follows the HTTP/1 capture preview |
 | WebSocket capture | yes | Messages recorded and shown; relay only |
-| WebSocket intercept, edit, inject | later (M6) | |
+| WebSocket intercept, edit, inject | yes (M6) | Capture and relay arrive earlier |
 | Intercept (pause, edit, resume, drop) | yes | Requests and responses, by filter |
@@ -313,3 +313,3 @@
 
-The split keeps the two rider-licensed, fast-moving libraries in two crates, and keeps everything that parses hostile input free of async code so it can be fuzzed and property-tested directly.
+Keep the core protocol and store independent of the runtime. Audit the actual dependencies of the engine, API server, TUI, testbed and later network services in both default and packaged builds. Record the resolved graph with the decision in section 1.1.
 
@@ -1042,3 +1042,3 @@
 - Performance pass. Packaging (binaries, with the licence rider). Documentation.
-- Exit: first release.
+- First packaged release. Check the feature table against the shipped build, record the supported platforms and known limitations, and repeat the M2 capture workflow on the installed binary.
 
@@ -1069,3 +1069,3 @@
 | Writing our own HTTP/1 codec | Bugs in a security-critical parser | Sans-io, fuzzed from day one, property tests, corpus from real traffic |
-| HTTP/2 deferred | A few HTTP/2-only targets (some gRPC) do not work in v1 | Stated limitation; pass-through for those hosts; M6 |
+| Native HTTP/2 arrives in M6 | The HTTP/1 capture preview cannot inspect HTTP/2-only services | Document the preview limitation and verify negotiated protocols in the packaged build |
 | rustls has no TLS 1.0/1.1 or legacy ciphers | Cannot intercept very old servers | Stated limitation; pass-through; revisit if it matters in practice |
````

### 4. Make captured credentials private throughout the project

**Priority**  High impact · low effort to specify

**Current state**

Section 13 offers opt-in export redaction. Section 6.6 puts decoded text in FTS, section 9.8 makes macros suitable for Git, and section 7 promises raw and shell-friendly output. A redacted header in one report still leaves several ways to share the same credential.

**Proposed change**

Define owner-only raw storage and a redacted default for shareable artifacts. Explicitly name which outputs can reveal original bytes.

**Rationale**

A cookie can appear in headers, a URL, a body, a rendered command and an audit argument. Someone committing a macro should be able to see when it needs a credential without committing the value.

**Benefits**

Users can exchange captures, macros and diagnostics with predictable defaults while retaining original evidence locally.

**Trade-offs**

Arbitrary bodies may contain unrecognisable secrets. Omitting them by default reduces the detail in a shared report.

**Implementation notes**

Seed a benign sentinel credential in every supported location. Check permissions and inspect exported artifacts, search snippets and diagnostics for the sentinel. Test raw export to an explicit private file separately.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -1105,3 +1105,4 @@
 - Lua scripts are trusted code and are documented as such. Project scripts in a freshly cloned directory do not load until `teapot scripts trust` has been run for that project.
-- Exports have `--redact` to mask cookies, authorization headers and matched secrets.
+- Create project data directories owner-only (0700) and capture files owner-only (0600), including blobs, SQLite sidecars, temporary files and browser profiles. Mark raw captures as sensitive. Keep private key material outside the project.
+- Redact credential headers, cookies, configured sensitive fields and URL parameters by default in shareable exports, command renderings and diagnostics. Omit arbitrary bodies from shared output unless selected explicitly. Raw export requires an explicit private destination. Audit actions and object IDs without secret arguments. Store credential references in portable macro definitions. Exclude sensitive fields from search snippets and derived indexes by default.
 - Every command that changes state or sends traffic is recorded in the project's `events` table.
````

### 5. Prevent duplicate actions after an uncertain response

**Priority**  High impact · low effort to specify

**Current state**

Section 9.3 prescribes a login and retry after an inferred logout. Section 9.8 runs a recorded sequence twice to verify it. The plan's own checkout example changes state. A timeout or login-looking response cannot establish whether the original action committed.

**Proposed change**

Require explicit approval for repeated side effects and surface an unknown outcome for interrupted submissions. Make macro verification side-effect free by default.

**Rationale**

A checkout that completed before its response was lost can be charged twice. Re-authentication is independent of whether retrying that transaction is safe.

**Benefits**

An operator can make an informed retry decision. Recording or inspecting a macro can be used on a real workflow without repeating its effects.

**Trade-offs**

Operators must resolve some interrupted flows manually. Fully verified macros need a resettable fixture or a deliberately approved environment.

**Implementation notes**

Use a benign fixture that increments a counter and disconnects before replying. Verify one increment, a recorded unknown outcome, and no implicit retry through either interface.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -662,3 +662,3 @@
 - Logged-out detection is inferred from the response difference between authenticated and unauthenticated requests (redirect to login, 401, marker text) and can be set explicitly.
-- When a replay, crawl, scan or fuzz request comes back logged out, the macro runs once and the request is retried.
+- After inferred logout, pause the affected session and record the evidence. Never automatically repeat an operation with possible side effects after a send or uncertain outcome. Show whether bytes were sent and require an explicit decision to repeat it.
 - CSRF tokens are tracked per session and substituted into outgoing requests.
@@ -825,3 +825,3 @@
 
-**Verification.** teapot then runs the macro twice. Every value that differed between the runs must be covered by a rule, and every step must get the same class of response as when recorded. `macros check` reports what it could not explain ("step 4 sends `nonce=9f3a…`, which appeared in no earlier response"), which is usually a value made by client-side script.
+**Verification.** `macros check` inspects recorded steps and reports unexplained values without sending traffic. Live verification of state-changing steps is a separate explicit action that identifies each effect and repetition count. Run repeated checkout verification against a resettable testbed.
 
````

### 6. Give the capture store a crash and disk-full contract

**Priority**  High impact · high effort

**Current state**

Sections 5.4 and 6.6 put batches in SQLite, large bodies in a filesystem tree, and truncated bodies in otherwise ordinary flows. Section 9.5 relies on WAL if the process is killed. There is no commit order spanning blobs and SQLite.

**Proposed change**

Publish immutable body files before committing their references, record completeness explicitly, and give restart, backup and disk exhaustion observable outcomes.

**Rationale**

A committed row can point to a missing file if the process dies between independent writes. Copying only `project.db` while a WAL is active can also omit committed transactions. [SQLite WAL documentation](https://sqlite.org/wal.html#the_wal_file)

**Benefits**

Offline readers can distinguish an empty body from lost evidence. A restored project can be checked before it is used.

**Trade-offs**

Durable blob publication adds filesystem work. Recovery and retention must account for multiple flows sharing a blob.

**Implementation notes**

Use a small deterministic capture with a shared blob and bodies on both sides of the inline and truncation thresholds. Interrupt publication, inject disk-full, reopen, then restore a snapshot and compare the retained hashes.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -450,4 +450,6 @@
 - Raw bodies are stored as received. Decoded views are computed on demand.
-- Bodies above a configurable limit (default 20 MB) stream through the proxy and are stored truncated with the full length noted.
-- Schema versioned with migrations from the start.
+- Bodies above a configurable limit (default 20 MB) stream through and are stored truncated.
+- Record captured length, observed length when known, and completeness (`complete`, `truncated` or `interrupted`) for each representation. Refuse operations requiring full bytes when only a prefix exists. A per-project disk budget covers indexes, WAL, temporary files and blobs. Stop accepting captures and expose a persistent error on disk exhaustion.
+- Write and sync a temporary blob, publish it atomically on the same filesystem and sync its directory before committing its SQLite reference. Mark interrupted flows at startup. Verify referenced files and reclaim unreferenced files only under exclusive writer ownership. Preserve blobs shared by retained flows.
+- Version migrations. For a backup, quiesce the writer, take a consistent database snapshot and copy its referenced immutable blobs while reclamation is paused. Verify a restored project by opening it and checking its references and hashes.
 
````

### 7. Bound the writer and UI queues under sustained load

**Priority**  High impact · high effort

**Current state**

Section 5.4 allows unbounded senders. Section 10.3 concludes that one notification per frame prevents a full queue. A stalled consumer can still accumulate notifications indefinitely. M0's 5,000 events/s measures the producer without defining what a stalled writer or UI may lose.

**Proposed change**

Give durable capture, view invalidation and stop commands distinct delivery guarantees. Measure queue bytes, writer lag and input latency when the consumers deliberately stall.

**Rationale**

Even one pending notice every 33 ms is about 1,800 notices in a minute. Counting flow records alone also hides how much queued body data they reference.

**Benefits**

Capture has a defined saturation response. Slow attached clients can catch up, and a stop remains actionable under load.

**Trade-offs**

Backpressure can slow a browser. Catching up from storage adds reads and can delay the view.

**Implementation notes**

Exercise the existing M0 workload with a paused UI and a slowed store. Record the configured memory budget and whether peak buffered bytes, durable counts, and p95 input-to-paint latency meet their declared limits.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -347,3 +347,3 @@
 
-Bridging uses asupersync's `try_send` / unbounded senders from async code and std channels on the thread side. No lock is held across an await.
+Bound capture queues by bytes and records. Apply backpressure before accepting more body chunks. Persist accepted evidence or report the capture failure explicitly. Give stop and cancellation an independent path. Expose pending bytes, oldest uncommitted age and capture failures in status.
 
@@ -967,3 +967,3 @@
 - The TUI keeps a view store: an index of flow summaries for the current filter, kept behind an `Arc` it shares with a bridge thread.
-- The bridge thread receives engine events, applies them to the store, and sends at most one coalesced `Dirty` message per frame interval. The queue cannot fill, and the engine never blocks on the UI.
+- Keep at most one outstanding `Dirty` notification. The consumer acknowledges the observed revision and rechecks for intervening updates. Slow clients resume from the last committed cursor or refresh a snapshot after a gap. In spike 2, stall the UI and writer separately at 5,000 events/s and measure buffered bytes, durable counts and input-to-paint latency against predeclared budgets.
 - The TUI runs a 33 ms tick while anything is live, and drops to a slow tick when idle.
````

### 8. Treat opening a captured project as a read-only operation

**Priority**  High impact · low effort to specify

**Current state**

Section 13 requires trust for project scripts, but section 8.3 automatically reloads changed files. Project discovery also brings in executable browser settings and section 9.5 uses a socket path stored in the project. Trusting one script version currently has no defined effect on its replacement.

**Proposed change**

Keep inspection available for an unfamiliar project. Bind execution trust to an approved revision of behavior-changing inputs, stored under user control. Validate the engine endpoint independently.

**Rationale**

A project copied from a colleague can contain useful evidence and machine-specific launch instructions in the same directory. A trust flag copied with the project cannot establish who approved those instructions.

**Benefits**

Routine sharing remains convenient. The UI can identify which specific files need approval before execution resumes.

**Trade-offs**

Intentional script or launch-setting edits now require renewed approval. This adds friction to extension development.

**Implementation notes**

Open a copied project with a changed hook, a custom browser command and a stale socket hint. Verify that capture history is readable, no child starts, and no client sends commands to the hinted endpoint.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -610,3 +610,3 @@
 - Order: bundled scripts, then `~/.config/teapot/scripts/`, then `.teapot/scripts/`. A later script with the same check ID replaces an earlier one.
-- Scripts reload on file change. `teapot scripts check` reports syntax and API errors without running.
+- Check candidate scripts without executing them. Reload approved revisions atomically. On an unapproved content change, disable the changed hook and report that approval is needed.
 - `teapot scripts new <kind>` writes a commented template (hook, passive check, active check, command).
@@ -1106,3 +1106,3 @@
 - Captured data is treated as hostile: escaped on output, size-limited on decode, never interpreted as commands.
-- Lua scripts are trusted code and are documented as such. Project scripts in a freshly cloned directory do not load until `teapot scripts trust` has been run for that project.
+- Opening an unfamiliar project permits offline inspection. Require user-local approval for executable project inputs, including Lua, browser executable/arguments and filesystem-mapping rules. Store approval outside the project, bound to its identity and the approved content digests. Expose `scripts trust` in help and the command registry. Validate engine discovery against a user-owned runtime directory and project identity before connecting.
 - Create project data directories owner-only (0700) and capture files owner-only (0600), including blobs, SQLite sidecars, temporary files and browser profiles. Mark raw captures as sensitive. Keep private key material outside the project.
````

### 9. Prevent the single Lua thread from waiting on itself

**Priority**  High impact · low effort to specify

**Current state**

Section 5.4 makes the engine wait for hook replies. Section 8.2 lets a hook call back into commands that may need the same Lua thread. An instruction counter cannot interrupt a thread already blocked in a host call.

**Proposed change**

Specify which calls are legal from a synchronous hook, a deadline for obtaining the decision, and what happens to a late reply.

**Rationale**

One blocked hook can strand every unrelated connection waiting on the same interpreter. Returning a typed error before entering a recursive wait is testable and leaves offline extensions useful.

**Benefits**

A script error is attributable to a specific flow, the stop path stays available, and a late response cannot modify completed evidence.

**Trade-offs**

Some existing script examples from other tools will need to move work out of hooks. A timeout alone cannot safely terminate arbitrary trusted native code.

**Implementation notes**

In the lab runtime, have a hook request a command that would call a second hook. Check that it gets a documented error, stop responds, and a second ordinary flow completes.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -575,3 +575,3 @@
 
-`mlua` with vendored Lua 5.4. One Lua state on its own thread. Scripts are trusted code, as mitmproxy add-ons are; this is documented, not sandboxed. Runaway scripts are stopped by an instruction-count limit per hook call.
+Use vendored Lua 5.4 on one host thread. In synchronous hooks, permit bounded local transforms and snapshot reads. Reject calls that would wait for this Lua host again. Apply a deadline to the engine's wait, abandon a timed-out edit and record the affected flow and script. Ignore late replies. Keep instruction limits for Lua execution and document blocking native calls as outside that guarantee.
 
````

### 10. Distinguish incomplete coverage from a clean CI result

**Priority**  High impact · low effort

**Current state**

Section 9.15 treats a missing finding as gone and defines CI failure only in terms of new findings. In the same plan, a job can stop on revocation or return blocked responses. Neither proves a previously observed issue was resolved.

**Proposed change**

Persist completion and coverage alongside baseline results. Give machine clients a distinct outcome for blocked, cancelled and incompatible comparisons.

**Rationale**

A completed comparison on matched coverage and an empty report following a cancellation can look identical to a script counting rows.

**Benefits**

An interrupted evaluation cannot produce a green build by accident. Operators can tell which observations really changed.

**Trade-offs**

Baseline files get larger, and CI users need to handle one additional failure reason.

**Implementation notes**

Compare the same benign fixture three ways: fully observed, interrupted halfway, and observed under a changed rule set. Assert the JSON reason, process status, and treatment of unobserved entries on each.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -906,4 +906,4 @@
 - `teapot runs save main` stores the current endpoint set and findings as a named baseline. It can be exported as a file and committed.
-- `teapot runs diff main` reports what is new and what is gone: endpoints, parameters, findings.
-- `teapot scan start --wait --baseline main --fail-on new` exits non-zero only for findings that are not in the baseline.
+- Save terminal job state, rule-set version, scope and which inputs were evaluated. Compare only compatible observations. Mark a baseline entry that was skipped or blocked as unevaluated. A completed comparable observation is required to mark it gone.
+- With `--wait --baseline ... --fail-on new`, exit 0 only for a completed, comparable evaluation with no new failures. Return a nonzero operational result for incomplete or incompatible runs and a stable JSON reason distinguishing that outcome from new findings.
 - This needs findings to have a stable fingerprint: check ID, endpoint shape and insertion point, never flow IDs or timestamps. That is a requirement on the findings model from M5 onward.
````

### 11. Make engine identity and reconnect behavior explicit

**Priority**  Medium impact · low effort

**Current state**

Section 5.1 promises one engine per project, concurrent human and CLI clients, and direct SQLite reads when the engine is absent. It leaves two simultaneous starts, ambiguous socket failures and the lifetime of `@sel` unspecified.

**Proposed change**

Give the engine an exclusive project lock and a versioned handshake. Make CLI selection deterministic with two attached TUIs.

**Rationale**

A socket timeout can mean a live engine is busy. Treating it as an invitation to start a second writer or choose someone else's selection can silently direct a command at the wrong state.

**Benefits**

Concurrent starts converge on one writer. Clients can explain wrong-project and version errors before executing a command.

**Trade-offs**

Requires one small startup protocol and a stable project identifier in the scratch project as well.

**Implementation notes**

Start two processes against one project, start another project with the same basename, attach two TUIs and restart one engine. Exercise a stale socket and an inaccessible live socket.

**Git diff**

````diff
--- a/notes/plan.md
+++ b/notes/plan.md
@@ -295,3 +295,4 @@
 - Either way the engine exposes a control socket, so an agent can drive the session a human is watching.
-- CLI commands connect to the socket. Read-only commands (`flows list`, `findings list`) fall back to opening the database directly when no engine is running, so recorded projects are always inspectable.
+- Hold an exclusive project writer lock for the engine lifetime. Start, migration and stale socket cleanup all respect that lock. Clients verify project ID, engine instance ID and protocol version before sending a command. An inaccessible live engine returns a diagnostic. Offline history queries open the store read-only.
+- Bind `@sel` to a TUI client. Other clients supply a flow ID or explicitly identify the selecting client. Resolve relative selectors once at command acceptance and return the resolved IDs.
 - Control protocol: newline-delimited JSON over a Unix socket in `$XDG_RUNTIME_DIR/teapot/<project>.sock`, mode 0600. Request is `{id, command, args}`. Reply is the same envelope the CLI prints. Streaming commands (`flows tail`) send one object per line.
````
