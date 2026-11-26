# M6 layout

bn-10qc lays out the first packaged-release milestone (bn-2nx). The
new modules reserve owners and contracts, and the registration slots are
empty until their owners land. The shared-types and migration bone,
bn-24ce, lands before any feature work.

In the paths below, `core/`, `store/`, `engine/`, `api/`, `tui/` and
`testbed/` mean the corresponding `crates/teapot-*/src/` directories.
`bin/` means `crates/teapot/src/`. `cli-tests/`, `lab-tests/` and
`sim-tests/` mean `crates/teapot/tests/cli/`,
`crates/teapot-engine/tests/lab/` and `crates/teapot-tui/tests/sim/`.
Register a new lab module once, in `crates/teapot-engine/tests/lab_scripts.rs`
or `crates/teapot-engine/tests/lab_transport.rs`, with the suites that share
its fixtures. The module files stay under `lab-tests/`.

## Spike decisions

- **Native HTTP/2 is GO.** Use asupersync 0.6.2's sans-I/O
  `h2::Connection` and `FrameCodec` on a supplied stream
  ([bn-32hs results](../spikes/h2/RESULTS.md)). The bone called its
  directory `engine/h2/`; the spike's `driver` and `raw` split lives there
  for reuse by the client-facing relay and the upstream/replay paths.
  `engine/relay/h2.rs` is the pipeline adapter. Retain exact received frame
  bytes, including incomplete evidence on errors, before applying the
  connection state machine. Keep one writer per connection and explicitly
  bound parser memory, protocol overhead and idle continuation waits. For
  the existing race method, `engine/replay/hold.rs` is the transport boundary
  and bn-sp8v owns its review. Report transport evidence at the layer
  actually observed. Native negotiation is TLS ALPN and the SOCKS listener
  shares the CONNECT target admission. HTTP/2 cleartext remains outside M6.
- **Impersonate option A is NO-GO on pinned wreq.** The
  [bn-z698 results](../spikes/impersonate/RESULTS.md) show that its HTTP/2
  URI authority and TLS SNI cannot be set independently. HTTP/1-only
  interoperability in that spike leaves reduced fidelity and needs an
  explicit product decision. The earlier release-feature choice on bn-2nx
  predates this result. The layout reserves an empty workspace crate,
  dependency rows and test modules. No default or release wiring is added.
  Keep the native backend seam independent. Hold production
  `bn-e95q → bn-1mm9` and their dependent activation, diagnostics,
  automatic clearance and release claims until the lead records a revised
  scope. Loopback fixtures and the redacted store contract have independent
  value and can proceed within their individual acceptance boundaries.
  Retain the full milestone exit requirements in bn-jyc2 until the lead
  updates them.

## Rules for workers

1. Edit files in your row's **Owns** column and named **Edit points**. Use
   **Reads** to find existing APIs. If a shared hunk needs another owner,
   tell the lead before parallel work starts.
2. The layout declares the new modules. Add private submodules under a
   module you own. Edit a shared module list or manifest only at a named
   edit point. Give each test its own assigned module.
3. Insert directly under your `// bn-xxxx:` slot in the
   `// M6 (notes/m6-layout.md):` group. Leave both slot comments intact
   when filling adjacent slots or removing a line you own. In Cargo
   manifests the same groups use TOML's `#` comments. A slot next to
   an existing statement marks its edit point. If two bones must change an
   existing statement or match arm, apply the order in the sequential
   edits table.
4. **Schema.** bn-24ce adds version 9. Coordinate additions with the lead.
   bn-208i uses a separate version 10 migration so existing version 9
   projects can upgrade without changing their original schema contract.
   bn-u4h5 appends version 11 for run grouping so deployed version 10
   projects upgrade without editing either historical migration. Keep the
   version 8, version 9 and version 10 migration regressions.
5. **Sending.** Scan, fuzz, race, minimise, active checks and repro verification
   use `ctx.sessions` and, inside a job, `JobRef::admit` before sending.
   Preserve the existing per-host and global limits. Refused sends cost no
   unit. Timing probes, race and repro verification have no retry.
   Leave `retry_unknown_once` scoped to its existing paths.
6. **Passive never sends.** The read-only snapshot and the
   `not-in-passive` error shape apply to passive checks and lead rules.
7. **Methods.** Scans send GET and HEAD unless `--methods all --yes`.
   For fuzz, race and repro verification, non-GET/HEAD needs `--yes`.
   Report skipped scan points with the exact inclusion command.
8. **Credentials.** Findings, leads, fuzz rows, exports, health, audit logs
   and listings redact at the writer. A full reproduction is an explicit
   exception with a stderr notice and mode 0600 output files. Preserve the
   `--no-redact` and `--values` opt-ins and the leakage suite.
9. **Origins.** Preserve `scan`, `fuzz`, `race` and `minimise` on their
   flows and job kinds. Reserve a clearance-solve origin for attribution
   in bn-24ce, with the same label for its job kind if that job is built.
10. **HTML.** Read HTML through `core/html` and its `t.html` wrapper.
11. **CLI surfaces.** Put a `pub const SURFACE: crate::m6_surface::Surface`
    in your own CLI test module and add one reference under your
    `m6_surface.rs` slot. Start with `..Surface::EMPTY`. Keep the shared
    snapshot validation wired through the surface adapter. The existing
    M5 command remains owned by its M5 surface when M6 adds a flag. An M6
    row can supply additional tests or printed examples for that flag.
12. **Snapshots.** Update help, guides, schema and command-list snapshots
    with the generator. In a conflict take one side and regenerate using
    `INSTA_UPDATE=always cargo test -p teapot --test cli` in the workspace
    with the project build lock where applicable. Use the sim harness for
    TUI snapshots. Always review the regenerated diff.
13. **Config.** Keep kebab-case keys and reject unknown keys. HTTP/2 and
    SOCKS extend `[proxy]`, WebSocket rules extend `[intercept]`, and
    challenge keys extend `[challenge]`. The `SECTIONS` slots reserve
    ownership if a separate section is needed after review.
14. **Tests and time.** Use the lab clock for product deadlines where
    possible. Explain a new test over two seconds in its source. Check
    process-wide fixtures under both threaded Cargo and nextest.
15. **Dependencies.** Record the reason and licence, run `cargo deny check`
    and regenerate THIRD-PARTY-NOTICES. Use the named dependency-table
    slot and leave the profile block to its owner.
16. **Prior milestone rules.** Use `SharedClock` in engine code, loopback
    fixtures, stable Rust and no `unsafe` or production `unwrap`.
    Use asupersync for the engine and keep teapot-lua lightweight. Keep
    Chromium's sandbox enabled. A future private backend runtime needs an
    explicit release decision and a separate boundary.
17. **Handoff.** Use a seeded Maw workspace and run `just check` after
    the last sync and edit. Commit exactly its stamped tree. The lead
    merges reviewed work through Edict.
18. **Generated files.** In a conflict involving THIRD-PARTY-NOTICES or
    any `.snap` file, take one side and regenerate from the merged
    inputs. Do not merge generated text by hand.
19. **Determinism.** No test assertion depends on wall-clock speed
    (bn-3j6h, bn-3mwa). Use explicit hand-offs between real threads and
    virtual time, and observable commit barriers before reading the store
    to assert absence. Benchmark wall-clock data belongs in performance
    results. A real external tool can have a bounded completion deadline.
20. **Worker note.** The lead routes bn-z698 (spike complete), bn-e95q,
    bn-1mm9, bn-33km, bn-yzb1, bn-1h64, bn-sp8v and bn-1rlz before work
    starts, taking the bone's own Worker note and provider safeguards into
    account. Routing does not resolve the protocol decision above.

## Module tree

Leaf placeholders are doc comments only. Directory roots also declare
their reserved children. Existing source files keep their current owners.

```text
core/http2_translate.rs                 bn-817c
core/socks5.rs                          bn-rii2
engine/h2/{mod,driver,raw}.rs            bn-1ym2
engine/h2/client.rs                     bn-ksw5
engine/h2/upstream.rs                   bn-1nh4
engine/relay/h2.rs                      bn-ksw5, then bn-817c
engine/socks/mod.rs                     bn-rii2
engine/upstream/backend.rs              bn-x7lj
engine/clearance/mod.rs                 bn-1peh
engine/clearance/capture.rs             bn-2m4t
engine/clearance/jobs.rs                bn-33km
store/clearances.rs                     bn-1peh
engine/websocket/intercept.rs           bn-2f58
engine/websocket/inject.rs              bn-cad7
{api,engine}/commands/demo.rs           bn-3pxi
{api,engine}/commands/flows_ws.rs       bn-2je8
{api,engine}/commands/intercept_ws.rs   bn-2je8
engine/commands/doctor_target.rs        bn-yzb1
tui/overlays/tour/mod.rs                bn-2tug
tui/overlays/tour/items.rs              bn-1mdq
tui/overlays/websocket_intercept.rs     bn-q1xx
tui/views/flows/websocket.rs            bn-q1xx
testbed/endpoints/app/challenge.rs      bn-1h64
testbed/endpoints/app/demo.rs           bn-3pxi
testbed/server/h2.rs                    bn-3t5d
crates/teapot-impersonate/src/lib.rs     bn-e95q (inactive, empty default feature set)
crates/teapot-store/tests/schema_m6.rs  bn-24ce
crates/teapot-store/tests/schema_v11.rs bn-u4h5
```

The lab harness declares `h2_{driver,client,upstream,translation,replay,race}`,
`m6_{backend,impersonate,challenge_switch,clearance,clearance_capture,
clearance_jobs,ws_intercept,ws_inject,socks,socks_containment,containment,
race_containment,clearance_containment}`. The CLI harness declares
`m6_{demo,doctor_target,http2_interop,http2_protocol,http2_race,http2_replay,
limits,release,socks,tui_detach,websocket,exit,help,surface}` and
`leakage_m6`. The sim harness declares `m6_{flow_protocol,websocket,tour,
refilter,notes,diff,status}`. Each test stub names its owner and behavior
in its module doc. A fuzz binary needs a real entry point and registration
in the isolated fuzz crate; bn-rii2 owns the parser target and bn-1ym2
chooses the driver property or fuzz target.

The WebSocket pane belongs to the Flows detail and reuses its selection.
The queue editor uses the common intercept workflow. The tour overlays the
current view and has its own context. Preserve the existing Flows default
text columns and expose the CLI protocol via the opt-in `proto` field;
the TUI can add the column as specified in bn-2ytv. Use `t` for the tour
only in the demo context after checking the existing bindings. bn-1mdq
owns the `demo` guide topic so the command and tour content have one
registration owner.

### CLI surfaces

`cli-tests/m6_surface.rs` reuses the M5 `Surface` type. The existing
shared CLI checks consume both tables for fixtures, structural and
real-output validation, command examples and escaped output. M5's
ownership validations still inspect the M5 table. bn-28pg owns the M6
ownership assertions and runs guide walks and every M6 `printed_as_is`
entry against the testbed. It checks coverage of new commands plus the
declared changes to existing commands. Prefer the new surface entries for
M6 additions and maintain existing M5 rows when an existing contract
changes. No warning suppressions were added for the placeholders.

## Schema history and shared types

`schema_m5.rs` pins migration 8 in the catalog and exercises a v7 project
migrating to the current schema. The current-version assertion lives in
`version_nine_keeps_the_original_m6_migration` in
`crates/teapot-store/tests/schema_m6.rs`. That test file also covers the
direct upgrade from a populated v8 project and the integrity checks used by
`projects verify`. bn-208i owns the append-only version 10 header-index
migration. bn-u4h5 owns the append-only version 11 run-group migration and
its populated v10-to-v11, rollback/retry, idempotence and fresh-schema
regressions in `schema_v11.rs`; neither changes the version 9 contract.

| Shared contract | Where and who fills it |
|---|---|
| `Mode::Socks5` and start/config parsing | bn-24ce defines the text and parsing; bn-rii2 serves it and bn-lc16 exposes it to tools. |
| `FlowHttpVersion::{Http1_0,Http1_1,Http2}` (`HTTP/1.0`, `HTTP/1.1`, `HTTP/2`), optional `h2_stream`; `flows.http_version`, `flows.h2_stream` | bn-ksw5 and bn-1nh4 record the respective leg; bn-817c handles translation; bn-hty8 uses replay protocol; bn-2ytv exposes protocol and stream id. The existing lossless start-line `HttpVersion` retains its wire representation. |
| `WsMessage.provenance` (`WsProvenance` with `relayed`, `edited`, `injected`, `dropped`) and `received_payload` (`ws_messages.received_*`) | bn-2f58 records relayed decisions; bn-cad7 records injection; bn-2je8 and bn-q1xx consume them. `payload` is the captured sent body, or the received body for a drop. `received_payload` holds the distinct original body for an edit. |
| `Origin::ClearanceSolve` and `jobs::CLEARANCE_SOLVE_KIND` (`clearance-solve`) | Stable attribution on records if bn-33km proceeds. |
| `core::session::Clearance` and `clearances` table, keyed by canonical host, with a random non-secret record id, effective-egress binding evidence, User-Agent, client hints, acquisition and optional expiry times, and cookies by name | Defined by bn-24ce, managed by bn-1peh and bn-1vh6, manual write path in bn-2m4t, reserved job write path in bn-33km. Credential fields use `Secret`; persistence explicitly reads values. Acquisition cannot supply its own identity. Every replacement gets a new random record id; originated and bound-listener prepared states carry that id, host, exact applied egress, exact expiry and live manager through retries, redirects, races, WebSocket upgrades and H1/H2 dispatch. The wire owner takes a writer-excluding lease through H1 write/flush or H2 credential HEADERS, so replacement/revoke/provider/backend mutations serialize before or after emission; it separately revalidates clock expiry at the irreversible write. A held HTTP/1 group checks every carried deadline in the same locked all-or-none decision that releases its final bytes. A backend-proved effective egress may be durable across generations; the current direct/configured-proxy fallback is only an opaque canonical route/backend/proxy-address witness bound to a non-restartable transport generation, so its rows fail closed after restart or network-generation rollover. It is not described as proof of public egress. |
| `ConnectionFacts.upstream_backend` (`UpstreamBackend` with `native`, `impersonate`) | bn-x7lj records native; bn-1mm9 fills the optional variant if the product decision permits it. |
| `RaceSpec.protocol` and `RaceResult.protocol` (`RaceProtocol` with `http1-last-byte`, `http2-single-packet`) | bn-24ce defaults to `http1-last-byte`; bn-sp8v owns the native HTTP/2 behavior and accurate evidence. |
| `DoctorArgs.target` | bn-24ce defines the optional field; bn-yzb1 registers the type on the command and owns behavior and diagnostics subject to the protocol decision. |
| `HealthSnapshot.h2_downstream_connections`, `h2_downstream_streams`, `h2_upstream_connections`, `h2_upstream_streams`, `paused_ws_messages` and `clearances` | bn-24ce sets serialization defaults; bn-ksw5, bn-1nh4, bn-2f58 and bn-1peh fill counts at their respective boundaries. |

## Bones and files

The dependencies column lists direct tracker prerequisites. A wave can
add an ordering edge to avoid shared edits. Tasks added to the M6 backlog
after the planning comment are included below. The goal bones bn-2nx,
bn-2k0u, bn-2xbr, bn-2uip, bn-1g9w, bn-370t, bn-snc2, bn-1qkz,
bn-25os, bn-wru7, bn-pze0 and bn-1hh0 group the work and own no source files.

### Foundation

| Bone | Work | Owns | Reads | Edit points | Dependencies |
|---|---|---|---|---|---|
| bn-10qc | Layout | This note, declarations, stubs and surface bridge | M5 layout, plan and both spikes | Shared files table below | bn-1vd4, bn-283, bn-32hs, bn-z698 |
| bn-24ce | Shared types and v9 | `store/sql/v9_m6.sql`, schema test and shared declarations above | v8 and current serialization | Mode parsing, flow/WS store readers and writers, `MIGRATIONS`, status, race and doctor args | bn-10qc |
| bn-u4h5 | Run grouping and v11 | `store/sql/v11_run_groups.sql`, `store/runs.rs`, `store/tests/schema_v11.rs` | Referenced send/job accounting and v10 schema | Append-only `MIGRATIONS` entry, run command surfaces and accounting tests | bn-6e58, bn-208i |

### Native HTTP/2

| Bone | Work | Owns | Reads | Edit points | Dependencies |
|---|---|---|---|---|---|
| bn-1ym2 | Supplied-stream driver | `engine/h2/{mod,driver,raw}.rs`, `lab-tests/h2_driver.rs` | H2 spike, clock and stream abstraction | `store/config/proxy.rs` limits and key metadata; fuzz registration if needed | bn-24ce, bn-32hs |
| bn-ksw5 | Downstream ALPN and relay | `engine/h2/client.rs`, `engine/relay/h2.rs`, `lab-tests/h2_client.rs` | Driver, pipeline, CONNECT gates | Dispatch, CONNECT, intercept ALPN, proxy config and status slots | bn-1ym2 |
| bn-1nh4 | Native upstream ALPN and pool | `engine/h2/upstream.rs`, `lab-tests/h2_upstream.rs` | Driver, gate and native backend | `upstream/{connector,pool}.rs`, client ALPN, lifecycle and status | bn-1ym2, bn-x7lj |
| bn-817c | Version translation | `core/http2_translate.rs`, `lab-tests/h2_translation.rs` | HTTP/1 codec, H2 driver and body pipeline | `engine/relay/h2.rs` and HTTP/1 send path | bn-1nh4, bn-ksw5 |
| bn-hty8 | H2 replay and send | `lab-tests/h2_replay.rs`, `cli-tests/m6_http2_replay.rs` | Upstream, SessionSend and recorded protocol | Replay and sessions, request/replay command pairs, macro steps and surface | bn-1nh4 |
| bn-2ytv | Protocol display, filters and HAR | `cli-tests/m6_http2_protocol.rs`, `sim-tests/m6_flow_protocol.rs` | Stored version and stream ID | Core filter, filter SQL, flows list/show, HAR imports and exports, Flows view, `http2` topic and surface | bn-24ce, bn-ksw5 |
| bn-3t5d | Tool interoperability | `testbed/server/h2.rs`, `cli-tests/m6_http2_interop.rs` | Native H2, browser and tool test harness | Testbed server/TLS and opt-in test scripts | bn-1z1b, bn-817c |
| bn-sp8v | Native H2 race protocol | `lab-tests/h2_race.rs`, `cli-tests/m6_http2_race.rs` | H2 spike, native upstream and race contract | `engine/race/mod.rs`, `engine/replay/hold.rs`, race command pair and surface | bn-1nh4, bn-32hs |

### WebSocket and SOCKS

| Bone | Work | Owns | Reads | Edit points | Dependencies |
|---|---|---|---|---|---|
| bn-2f58 | WebSocket intercept | `engine/websocket/intercept.rs`, `lab-tests/m6_ws_intercept.rs` | Flow capture, Lua and common intercept | WebSocket relay, HTTP intercept queue, intercept settings, lifecycle and status | bn-24ce |
| bn-cad7 | WebSocket operator messages | `engine/websocket/inject.rs`, `lab-tests/m6_ws_inject.rs` | WebSocket intercept, lease and allocator | WebSocket relay after bn-2f58 | bn-2f58 |
| bn-2je8 | WebSocket commands | `{api,engine}/commands/{flows_ws,intercept_ws}.rs`, `cli-tests/m6_websocket.rs` | Queue, injection and message store | Existing intercept args and handlers, command/policy registration, `websocket` topic and surface | bn-2f58, bn-cad7 |
| bn-q1xx | WebSocket pane and editor | `tui/views/flows/websocket.rs`, `tui/overlays/websocket_intercept.rs`, `sim-tests/m6_websocket.rs` | WebSocket commands, Flows and intercept UX | App and action slots, Flows after protocol display | bn-2je8, bn-2ytv |
| bn-rii2 | SOCKS5 listener and parser | `core/socks5.rs`, `engine/socks/`, `lab-tests/m6_socks.rs`, parser fuzz target | Listener, admission and mode | Peek, CONNECT target seam, lifecycle, fuzz manifest and `just fuzz-smoke` | bn-24ce |
| bn-lc16 | SOCKS5 for tools | `cli-tests/m6_socks.rs`, `socks` topic | Run command, mode and listener report | API and engine run commands, `bin/doctor.rs`, surface | bn-rii2 |

### Backend and clearance

| Bone | Work | Owns | Reads | Edit points | Dependencies |
|---|---|---|---|---|---|
| bn-x7lj | Native backend interface | `engine/upstream/backend.rs`, `lab-tests/m6_backend.rs` | Checked connector, pool, scope and pass | `upstream/{connector,mod}.rs`, lifecycle | bn-24ce |
| bn-e95q | Optional backend crate | `crates/teapot-impersonate/` and crate tests | Impersonate spike and native interface | Dependency/feature rows, `deny.toml`, `about.toml`, `about.hbs`, notices and CI | bn-x7lj, bn-z698 |
| bn-1mm9 | Optional backend integration | `lab-tests/m6_impersonate.rs` | Backend contract and protocol decision | `upstream/{backend,connector}.rs`, hosts handler/settings, lifecycle | bn-e95q |
| bn-1h64 | Loopback challenge fixture | `testbed/endpoints/app/challenge.rs` and fixture tests | Router, fixture TLS and containment | Route slots and router | bn-24ce |
| bn-1peh | Clearance store | `engine/clearance/mod.rs`, `store/clearances.rs`, `lab-tests/m6_clearance.rs` | v9 record, cookie matcher and session stages | Session stage and show command, lifecycle and status | bn-24ce |
| bn-2m4t | Manual clearance capture | `engine/clearance/capture.rs`, `lab-tests/m6_clearance_capture.rs` | Loopback fixture, scope and clearance store | Clearance parent, relay response observation and challenge config | bn-1h64, bn-1peh |
| bn-1mm4 | Automatic backend choice | `lab-tests/m6_challenge_switch.rs` | Backend and challenge events | Challenge engine and config | bn-1h64, bn-1mm9 |
| bn-33km | Clearance jobs | `engine/clearance/jobs.rs`, `lab-tests/m6_clearance_jobs.rs` | Job listener and manual clearance paths | Challenge engine/config, jobs and sessions | bn-1h64, bn-1mm4, bn-1peh, bn-1z1b |
| bn-yzb1 | Doctor target | `engine/commands/doctor_target.rs`, `cli-tests/m6_doctor_target.rs`, `bot-protection` topic | Doctor args, gate, challenge and backend | `bin/doctor.rs`, `api/commands/doctor.rs`, surface | bn-1h64, bn-1mm9 |

### Demo and TUI process

| Bone | Work | Owns | Reads | Edit points | Dependencies |
|---|---|---|---|---|---|
| bn-3pxi | Loopback demo | `{api,engine}/commands/demo.rs`, `testbed/endpoints/app/demo.rs`, `cli-tests/m6_demo.rs` | Testbed, projects, scope and launcher | CLI front end, binary manifest, registries, policy, route slots and surface | bn-24ce |
| bn-2tug | Tour overlay | `tui/overlays/tour/mod.rs`, `sim-tests/m6_tour.rs` | Demo, events and overlay host | App and action slots, CLI tour entry | bn-3pxi |
| bn-1mdq | Tour contents | `tui/overlays/tour/items.rs` and walkthrough fixture | Overlay, testbed and public commands | `demo` topic and tour content | bn-2tug |
| bn-2ws0 | Detached TUI engine | `cli-tests/m6_tui_detach.rs`, launcher path | Detached proxy and attach | CLI TUI launcher and `tui/app/{client,attach,quit}.rs` | bn-24ce, bn-f6h6 |
| bn-qfk4 | Enforced TUI engine | Enforced launch and cases in `cli-tests/m6_tui_detach.rs` | Detached TUI and playpen attach | Same launcher and client after bn-2ws0 | bn-24ce, bn-2ws0 |

### Performance, packages and exit

| Bone | Work | Owns | Reads | Edit points | Dependencies |
|---|---|---|---|---|---|
| bn-208i | Text index | `store/index.rs`, `store/index/`, benchmarks | Baseline and writer | Filter SQL, schema v10, query tests and performance note | bn-24ce, bn-jrw3 |
| bn-38eu | Large refilter | `sim-tests/m6_refilter.rs`, `tui/bridge/store.rs` | Baseline, summaries and filter evaluator | TUI and store list query, performance note | bn-24ce, bn-jrw3 |
| bn-2oa9 | Coded-body window | Flows show window and decoder tests | Decode limits, blobs and body view | `engine/commands/flows.rs` window, decode path and performance note | bn-24ce, bn-jrw3 |
| bn-3ae3 | Key-to-paint | `notes/m2-tick.md` and pty harness changes | TUI input and paint boundary | TUI status/debug marker | bn-24ce |
| bn-2pxp | Protocol benchmark | Final `notes/m6-perf.md` and bench harness | Pre-M6 baseline and feature paths | Bench cases after feature owners | bn-1mm9, bn-2f58, bn-2oa9, bn-38eu, bn-817c, bn-rii2 |
| bn-uhm6 | Suite profiling | Suite-time results in `notes/build-speed.md` | Baseline, nextest and flake fixes | Measured slow cases and common lab files | bn-1528, bn-24ce, bn-3j6h, bn-3mwa, bn-jrw3 |
| bn-1x31 | macOS smoke | Platform smoke checks | Native gate and platform interfaces | CI workflow after optional backend job; platform fixes by owner | bn-24ce |
| bn-gw5m | Release build and version | Profile/recipe, `cli-tests/m6_release.rs` | Licence inputs and feature decision | Justfile, profile, version and schema, generated notices | bn-2z5j, bn-e95q |
| bn-1qmz | Packaging checks | Archive tests in `cli-tests/m6_release.rs` | Release recipe, rider and licences | Justfile after bn-gw5m, notices regeneration | bn-1528, bn-3j6h, bn-3mwa, bn-gw5m |
| bn-d6cm | Tagged release | `.github/workflows/release.yml` and packaging scripts | Build recipe, supported targets and archive checks | Shared workflows after macOS work | bn-1qmz, bn-1x31, bn-gw5m |
| bn-28pg | Snapshots and guide walks | `cli-tests/m6_surface.rs` assertions and guide walks | Surfaces, schemas and testbed | Generated snapshots and guide order after command owners | bn-1mdq, bn-2je8, bn-2ytv, bn-3pxi, bn-hty8, bn-lc16, bn-sp8v, bn-yzb1 |
| bn-2kko | User docs | README, install, quick start and area pages | Feature paths, tour and real limits | Feature claims after qualification | bn-1mdq, bn-2je8, bn-2ws0, bn-33km, bn-3gxa, bn-817c, bn-lc16, bn-yzb1 |
| bn-n5sk | Platforms and limits | `docs/limits.md` | Native platform and protocol qualification | Cross-links with user docs | bn-1vd4, bn-1x31, bn-33km, bn-817c, bn-cad7, bn-rii2 |
| bn-2pp | Hallpass dependency | Replacement pin and shipping metadata | Upstream release and vendor snapshot | Root Cargo row and lock, deny source policy and notices | bn-24ce, bn-32n |
| bn-1dre | SOCKS containment | `lab-tests/m6_socks_containment.rs` | Listener, gate and loopback fixtures | Isolated suite | bn-1528, bn-3j6h, bn-3mwa, bn-lc16 |
| bn-1n10 | H2 and WS containment | `lab-tests/m6_containment.rs`, `cli-tests/m6_limits.rs` | Gate, lease and completed native paths | Isolated suite | bn-1528, bn-1bnr, bn-1hox, bn-2je8, bn-3j6h, bn-3mwa, bn-817c, bn-cad7, bn-hty8, bn-sp8v |
| bn-26jy | H2 race containment | `lab-tests/m6_race_containment.rs` | Race engine and request accounting | Isolated suite | bn-1528, bn-1bnr, bn-3j6h, bn-3mwa, bn-sp8v |
| bn-1rlz | Clearance containment and leakage | `lab-tests/m6_clearance_containment.rs`, `cli-tests/leakage_m6.rs` | Store barriers and supported backend | Isolated suite | bn-1528, bn-1mm4, bn-1z1b, bn-2m4t, bn-33km, bn-3j6h, bn-3mwa, bn-yzb1 |
| bn-jyc2 | Packaged release exit | `notes/m6-exit.md`, `cli-tests/m6_exit.rs` | Installed release, plan and declared limits | Installed artifact evidence after exit predecessors | All scoped M6 exit predecessors on the bone |

### Carried work

| Bone | Work | Owns | Reads | Edit points | Dependencies |
|---|---|---|---|---|---|
| bn-2z5j | Public suffix data | `core/cookie/`, `core/session/origin.rs` and matching cases | Session matching and scope | Cargo slot, licence inputs, notices and public-suffix list date in `version --json` | bn-24ce |
| bn-1bnr | Hallpass witness path | Pass witness and in-process regression | Allocator, project dirs and hallpass API | Pass startup and hallpass vendor interface | bn-24ce |
| bn-32iq | Terminal probe type-ahead | Pty regression and upstream fix if needed | Probe and buffered input | Dependency bump through normal review if needed | bn-24ce |
| bn-y8cw | Host-only edit | Destination semantics and request editor | Replay and relay parsing and gate | Intercept, replay, editor, plan and relevant help | bn-24ce |
| bn-3gxa | Header whitespace | Wire fidelity regressions | HTTP/1 codec and raw-send behavior | HTTP/1 relay and replay, plan and limits | bn-24ce |
| bn-vqs4 | Drawn and used units | Accounting output and tests | Allocator status and receipts | Pass, proxy status and replay help, engine status slot | bn-24ce |
| bn-1gr8 | Notes at 80 columns | `sim-tests/m6_notes.rs`, notes and overlay layout | Sim coverage and tabs | Flows pane and overlay renderer | bn-24ce |
| bn-3al9 | Diff and removed body | `sim-tests/m6_diff.rs`, diff and editor | As-sent flow metadata | Flows show, TUI action slot and request editor | bn-24ce |
| bn-3gnn | TUI polish | `sim-tests/m6_status.rs`, confirm and status UI | Editors and overlays | TUI action slot, modal renderer, editor and sim snapshots | bn-24ce |
| bn-7121 | CLI help and output gaps | `cli-tests/m6_help.rs` and help cases | M2 exit and affected commands | CLI help, proxy/run/browser/stop, flows export/show and intercept commands | bn-24ce |
| bn-9o6r | Passive Lua budget | Passive runner, Lua scheduling and health tests | Queue and watchdog | Active workspace; coordinate any passive code overlap | — |
| bn-adj2 | Audit read barrier | M4/M5 leakage, authz compare and macro fixture readers | Writer commit acknowledgment | Active workspace; coordinate audit fixture reuse | — |
| bn-3u59 | Lab hand-offs | Lab real-thread and virtual-clock waits | bn-3j6h and lab runtime | Lab harness, optional dev-profiles and build-speed note | — |
| bn-1d92 | Real-time tests | Timing, watchdog and passive fixtures | Existing time-dependent tests | Passive/Lua timing, labs and build-speed note | — |
| bn-9ipr | Split lab binary | Engine integration test entry points | Lab structure, nextest and inventory | Lab module lists, nextest/CI filters and build-speed note | — |
| bn-1b46 | Overlapped scan endpoints | `engine/scan/run.rs`, scan lab tests | Lanes, budgets and check queue | Scan worker and report application | — |
| bn-14rc | Scan check errors | Report fields and tests | Endpoint test details | Scan runner, CLI/schema and TUI Jobs report | — |
| bn-11tu | Macro minimisation freshness | `engine/minimise/` and macro replay fixture | Scan freshness and repro budgets | `engine/scan/{fresh,repro}.rs` after scan scheduling and reports | — |
| bn-2tkf | Findings polish | `tui/views/findings/`, findings sim tests | Finding state and evidence | Shared sim coverage if needed | — |
| bn-nqg1 | Lead follow-up | Lead selection and follow-up tests | Own-flow status and authz compare | Leads engine and TUI follow-up result | — |
| bn-ya5k | Lead capacity | `engine/leads/cross.rs` and capacity test | Lead events and bounded state | Leads status reporting after follow-up if needed | — |
| bn-1tot | Job waiter lifetime | Authz/fuzz wait regressions and TUI wait text | Engine job ownership and disconnect handling | `engine/commands/{authz_compare,fuzz}.rs`, CLI authz cases and `tui/overlays/result/waiting.rs` | — |
| bn-u4h5 | Run grouping | Run accounting and lookup tests | Verified send refs and jobs | Request refs, store and job accounting after design | — |
| bn-186x | Job reference debits | Job refs and accounting tests | Dedicated allocator, receipts and budgets | Job handlers, allocator and store after earlier scan and race work | — |

## bn-zff1 attach contract exception

The 100k attach prerequisite crosses the existing TUI launch, flow tail,
store paging, and flow-mutation boundaries. It changes the flow subscription
and mutation notification contract together with the TUI bridge, rather than
only raising the snapshot limit. This work precedes bn-38eu and bn-3ae3 and
requires coordination at the existing engine flow and TUI attach edit points.
It introduces no schema migration.

## Shared files

| File | Slot group or edit point | Bones |
|---|---|---|
| Core, store and engine `lib.rs`; API/engine command and source module lists; TUI overlays and Flows module lists; testbed app and server lists; CLI/lab/sim `main.rs` | Layout owns declaration changes | bn-10qc; bn-9ipr later owns the lab harness split |
| `api/commands/mod.rs` | `ALL` | bn-2je8, bn-3pxi |
| `engine/commands/mod.rs` | `OFFLINE`, `ENGINE` | bn-2je8, bn-3pxi |
| `engine/policy_lock.rs` | `NOT_LOCKED`; use `LOCKED` only if policy requires it | bn-2je8, bn-3pxi |
| `api/commands/guide.rs` | `TOPICS` | bn-2ytv (`http2`), bn-2je8 (`websocket`), bn-lc16 (`socks`), bn-yzb1 (`bot-protection`), bn-1mdq (`demo`); bn-28pg checks the walks later |
| `store/config/mod.rs` | `SECTIONS` slots reserved for a separate config section if needed | bn-1ym2, bn-2f58, bn-rii2, bn-1mm4, bn-33km |
| `store/config/proxy.rs` | Mode, H2 limits and negotiation fields; order common key metadata updates | bn-24ce, bn-1ym2, bn-ksw5 |
| `store/config/challenge.rs` | Settings fields; order common key metadata updates | bn-2m4t, bn-1mm4, bn-33km |
| `store/sql/v9_m6.sql` | Historical v9 contract | bn-24ce |
| `store/sql/v10_header_index.sql` | Historical v10 contract | bn-208i |
| `store/schema.rs`, `store/sql/v11_run_groups.sql`, `store/tests/schema_v11.rs` | Append-only `MIGRATIONS` v11 and v10-to-v11 regressions | bn-u4h5 |
| `engine/engine.rs` | Context fields/initializers, start-up before/after registry, shutdown before listener cancellation | bn-x7lj, bn-1peh, bn-2f58, bn-rii2, bn-1nh4, bn-1mm9 |
| `engine/engine.rs` | `health()` live counts | bn-ksw5, bn-1nh4, bn-2f58, bn-1peh, bn-vqs4 |
| `engine/obs/status.rs` | `HealthSnapshot` fields and defaults | bn-24ce defines them; bn-ksw5, bn-1nh4, bn-2f58, bn-1peh fill live values |
| `engine/dispatch.rs` | Peek after preserving the bytes | bn-rii2, bn-ksw5 |
| `engine/connect.rs` | `serve_target` seam reservation and post-interception ALPN handoff | bn-rii2, then bn-ksw5 |
| `engine/tls/{intercept,client_config}.rs` | ALPN groups | bn-ksw5 owns intercept, bn-1nh4 owns client config |
| `tui/views/mod.rs` | Flows integration | bn-2ytv, bn-q1xx; both inside the existing view |
| `tui/app/mod.rs` | State, init, mouse, tick, dirty and draw | bn-2tug, bn-q1xx |
| `tui/app/actions.rs` | Key contexts and `ACTIONS` | bn-2tug, bn-q1xx; bn-3al9 and bn-3gnn actions only |
| `testbed/routes.rs` | Standalone routes and dispatch, where needed | bn-1h64, bn-3pxi |
| `testbed/endpoints/app/router.rs` | Groups and matching dispatch order | bn-1h64, bn-3pxi |
| `Cargo.toml` | Dependency rows and generated lockfile; profile changes follow the table below | bn-2z5j, bn-e95q, bn-2pp |
| `crates/teapot/Cargo.toml` | Binary dependency rows | bn-3pxi, bn-e95q |
| `cli-tests/m6_surface.rs` | `SURFACES` | bn-2je8, bn-3pxi, bn-lc16, bn-hty8, bn-2ytv, bn-sp8v, bn-yzb1; bn-28pg last for suite assertions |

### Dependencies and generated files

- Native HTTP/2 keeps the existing asupersync 0.6.2 dependency. The
  empty optional crate adds only its workspace lockfile entry. The
  layout introduces no third-party dependencies.
- bn-2z5j owns the `publicsuffix` pin, licence review and notices. If
  a future backend proceeds, bn-e95q records the selected upstream
  versions and licence inputs. The spike flags
  `CDLA-Permissive-2.0` for root certificate data and a separate
  vendored BoringSSL licence attribution.
- Regenerate Cargo.lock from merged manifests and notices from the
  agreed package feature set. The release recipe and archive tests use
  that same set.

## Merge waves

The table orders the merges and caps a wave at eight bones. A dependency
must be available in main before its consumer starts. A held bone leaves
its place empty, allowing later independent work to proceed once its own
prerequisites are present. A changed edit boundary requires the lead to
update the sequence before launching the new overlap.

| Wave | Bones in merge order |
|---|---|
| A1 (landed prerequisite work) | bn-32hs, bn-z698, bn-jrw3, bn-3j6h, bn-3mwa, bn-1528, bn-1z1b, bn-f6h6 |
| A2 (earlier milestone exit and hardening) | bn-1hox, bn-1vd4, bn-adj2; bn-9o6r coordinated through its existing workspace |
| B | bn-10qc |
| C | bn-24ce |
| 1 | bn-1ym2, bn-x7lj, bn-2f58, bn-rii2, bn-1peh, bn-1h64, bn-3pxi, bn-2z5j |
| 2 | bn-ksw5, bn-e95q, bn-cad7, bn-lc16, bn-2m4t, bn-2tug, bn-2ws0, bn-1bnr |
| 3 | bn-1nh4, bn-2je8, bn-qfk4, bn-y8cw, bn-38eu, bn-1x31, bn-32iq |
| 4 | bn-817c, bn-1mm9, bn-1mdq, bn-vqs4, bn-208i, bn-3ae3, bn-2oa9, bn-2tkf |
| 5 | bn-2ytv, bn-1mm4, bn-gw5m, bn-1b46 |
| 6 | bn-hty8, bn-3t5d, bn-yzb1, bn-1qmz, bn-nqg1, bn-1gr8 |
| 7 | bn-sp8v, bn-q1xx, bn-33km, bn-1dre |
| 8 | bn-1n10, bn-26jy, bn-1rlz, bn-d6cm, bn-28pg, bn-3gxa, bn-14rc |
| 9 | bn-2pxp, bn-2kko, bn-n5sk, bn-7121 |
| 10 | bn-3al9 |
| 11 | bn-3gnn |
| 12 | bn-uhm6 |
| Exit | bn-jyc2 |

The tracker does not list the newer carried follow-ups as exit
dependencies. Give the build/test and job refactors sequential places
after the core waves, or move a slot earlier with its edit boundaries
rechecked. The hallpass source migration remains contingent on bn-32n
and outside the packaged-release gate.

| Follow-up wave | Bones in merge order |
|---|---|
| F1 | bn-3u59, bn-1tot |
| F2 | bn-1d92, bn-ya5k, bn-11tu |
| F3 | bn-9ipr |
| F4 | bn-186x |
| F5 | bn-u4h5 |
| H (after external prerequisite) | bn-2pp |

### Sequential edits of one file

Slot groups permit parallel edits where bones insert independent lines
under their own comments. A sequence below places owners in separate
waves for shared existing lines, nearby control flow, or a generated file
with shared inputs. Move one bone to a later wave if a new shared hunk
turns up. Earlier milestone fixes are included where they affect the order.

| File or hunk | Required order |
|---|---|
| CONNECT admission and dispatch | bn-rii2 (1) → bn-ksw5 (2) |
| Existing proxy config key metadata and resolution | bn-24ce (C) → bn-1ym2 (1) → bn-ksw5 (2) |
| `upstream/connector.rs`, `upstream/pool.rs` and backend interface | bn-x7lj (1) → bn-1nh4 (3) → bn-1mm9 (4) |
| `engine/relay/h2.rs` and shared HTTP/1 relay path | bn-ksw5 (2) → bn-817c (4) → bn-3gxa (8) |
| `engine/websocket/relay.rs` | bn-2f58 (1) → bn-cad7 (2) |
| `engine/intercept/` and intercept commands | bn-2f58 (1) → bn-y8cw (3) for queue/destination; bn-2je8 (3) → bn-7121 (9) for commands |
| Session stage and clearance directory | bn-1peh (1) → bn-2m4t (2) → bn-hty8 (6) → bn-33km (7) |
| `engine/challenge/mod.rs` and challenge config | bn-2m4t config (2) → bn-1mm4 (5) → bn-33km (7) |
| Replay and requests send command path | bn-y8cw (3) → bn-vqs4 (4) → bn-hty8 (6) → bn-sp8v (7) → bn-3gxa (8) |
| `engine/race/mod.rs` and race command pair | bn-24ce (C) → bn-sp8v (7) → bn-186x (F4) |
| `bin/doctor.rs` | bn-lc16 (2) → bn-yzb1 (6) |
| Existing TUI launch, engine client, attach and quit | bn-f6h6 (A1) → bn-3pxi (1) → bn-2ws0 (2) → bn-qfk4 (3) |
| Tour overlay and content | bn-2tug (2) → bn-1mdq (4) |
| Store list queries, flow protocol and Flows view | bn-38eu (3) → bn-2ytv (5) → bn-1gr8 (6) → bn-q1xx (7) |
| `engine/commands/flows.rs` show and TUI editors/overlays | bn-2oa9 (4) → bn-2ytv (5) → bn-7121 (9) → bn-3al9 (10) → bn-3gnn (11) for shared portions |
| `engine/scan/run.rs`, fresh values and reproduction | bn-1b46 (5) → bn-14rc (8) → bn-11tu (F2) → bn-186x (F4) |
| Leads engine/status and follow-ups | bn-nqg1 (6) → bn-ya5k (F2) |
| Request refs, jobs and accounting | bn-vqs4 (4) → bn-sp8v (7) → bn-186x (F4) → bn-u4h5 (F5) |
| `notes/m6-perf.md` and measurements | bn-38eu (3) → bn-2oa9 (4) → bn-2pxp (9) |
| Common lab harness and `notes/build-speed.md` | bn-uhm6 (12) → bn-3u59 (F1) → bn-1d92 (F2) → bn-9ipr (F3); coordinate with bn-9o6r before any passive test changes |
| `.github/workflows/` and CI build setup | bn-1z1b (A1) → bn-e95q (2) → bn-1x31 (3) → bn-3t5d (6) → bn-d6cm (8) → bn-9ipr (F3) |
| `justfile` | bn-1z1b (A1) → bn-rii2 (1) → bn-gw5m (5) → bn-1qmz (6) → bn-d6cm (8) |
| Root Cargo profiles | bn-gw5m (5) → bn-3u59 (F1) if measurements warrant it |
| Version command JSON and schema | bn-2z5j (1) → bn-gw5m (5) |
| Dependency locks, licence inputs and THIRD-PARTY-NOTICES | bn-2z5j (1) → bn-e95q (2) → bn-gw5m (5) → bn-1qmz (6) → bn-2pp (H); regenerate from merged inputs |
| Shared new-command help and listings | bn-3pxi (1) → bn-2je8 (3) → bn-2ytv (5) → bn-28pg (8) → bn-7121 (9); regenerate any narrower snapshots that overlap in between |

bn-9o6r and bn-adj2 own their existing patches. The layout introduces
its own M6 suite modules and leaves the passive runner, M4/M5 leakage
modules and those patches' tests alone.

### Slot check

bn-10qc used the scaffold copy as `base` and made two copies, `a` and
`b`, each inserting one different line directly after its adjacent slot
comment. `git merge-file -p a base b` exited 0 for every pair. The output
matched the original file with exactly both lines inserted in slot order.
Copies are in the workspace's ignored `target/m6-slotcheck/`.

| Group | Adjacent owners |
|---|---|
| API `ALL` | bn-2je8 and bn-3pxi |
| Engine `OFFLINE` | bn-2je8 and bn-3pxi |
| Policy `NOT_LOCKED` | bn-2je8 and bn-3pxi |
| Config `SECTIONS` | bn-1ym2 and bn-2f58 |
| Guide `TOPICS` | bn-2ytv and bn-2je8 |
| App router groups | bn-1h64 and bn-3pxi |
| M6 CLI `SURFACES` | bn-2je8 and bn-3pxi |
| Root dependency table | bn-2z5j and bn-e95q |
