# teapot

Project type: cli, tui
Tools: `bones`, `maw`, `seal`, `rite`, `vessel`
Reviewer roles: security

## Primary directives

1. **Iterate quickly.** If any step in the development cycle is too slow, whether it be build time, test time, review time, etc, then fix it or call it out.
2. **Avoid ceremony.** We're trying to build a kick-ass product, not formally prove it's the best. They can be critical, but too many trials, goldens, sign-offs, evals, etc will kill the project.

<!-- Add project-specific context below: architecture, conventions, key files, etc. -->

### Project rules

- **A docs-only change may skip `just check`** (the owner, 2026-11-21). Docs-only means every changed file is `README.md`, `AGENTS.md`, another top-level `*.md`, or a file under `notes/` or `docs/`. Confirm it from the diff against `main`, not from memory. The exception is `notes/plan.md`: `crates/teapot/tests/cli/m3_exit.rs` reads its section 8.1 script at test time, so a change to it takes the full check. Everything else in the Rules below still applies: a bone, a workspace named after it, and the lead merges.
- **Run `just check-all` instead of `just check` for a change that touches the feature-gated code** (bn-28v3, bn-2jvvh). `just check` builds with no features, but the release archive and `just install` build with `--features impersonate`, so the code behind `cfg(feature = "impersonate")` is linted and tested only with the feature. `just check-all` is `just check` plus clippy with the feature and the feature's tests (the default-filter suite of every package that links `teapot-impersonate`), in one run whose parts overlap. It writes the same stamp `target/.check-ok`, and `target/.check-impersonate-ok`. Do not run `just check` and `just check-impersonate` one after the other: that does the same work in about 1.5 times the wall time under the check lock (notes/build-speed.md, "check-all"). Required for a change to `crates/teapot-impersonate`, `crates/teapot-engine/src/upstream`, relay, replay, challenge or clearance code. CI runs the feature's clippy and tests on every push (jobs "impersonate feature" and "impersonate tests", part of "CI ok"). It needs cmake, clang and libclang.
- **Start a new workspace from the build seed** (bn-2024): right after `maw ws create <bone> --from main`, run `maw exec <bone> -- just seed-into`. It copies a built target (`~/.cache/teapot-seed/current`) into the empty `target/`, so the first build reuses every dependency instead of building them all; it does nothing when `target/` is not empty or no seed exists. `just seed-status` says how stale the seed is; the lead refreshes it (`just seed-refresh`).
- **Run `just check` (or `just check-all`) last, on the tree you hand over** (bn-2024): a passing `just check` writes `target/.check-ok`, the hash of the working tree it passed on, and the land skips its own check when the workspace's committed tree is that tree. Commit exactly what you checked and change nothing after it; any later edit, or an untracked file left in the tree, makes the land run the whole check again.
- **A test never finds a free port and binds it later** (bn-sby1). Parallel checks take the port in between and the test fails with "address already in use". Bind port 0 once and keep the socket, give a product port 0 and read the address it reports, or hold a port that must refuse with `RefusedPort` (`teapot-test-support`, crate docs "Ports"). A guard test (`crates/teapot-test-support/tests/ports_guard.rs`) fails on a `free_port`-style function and on `bind(..).local_addr()` in one expression.
- **A test that reaches a `127.0.0.1:P` server by the name `localhost` must have `[::1]:P` held** (bn-yi2fj): the shared server helpers (`Testbed`, `tcp_v4_shadowed`, `refusable_listener`, `RefusedPort` at `127.0.0.1`) hold it for as long as their handle lives, and a test that binds its own `TcpListener` on `127.0.0.1` and dials it by name uses `teapot_test_support::shadow::tcp_v4_shadowed`.
- **A test that reads a child's output on a thread waits for that thread after the child exits** (bn-16vk). The child is gone, but the reader may not have taken its last bytes from the pipe, so a read right after `try_wait` can see nothing. Use `teapot_test_support::pipe::PipeReader` and call `drain()` once the child exits, or `join_within` for a reader of your own; a channel read until `Disconnected` needs neither, but `try_recv` and `try_iter` after an exit do not wait.
- **A test read that waits for a child or a peer has a bound** (bn-wy4s4). A child that never prints, or a peer that never writes, must fail the test, not hang it. Read a child's pipe through `teapot_test_support::pipe::LineReader` (`expect_line` for a first line) or `ChunkReader`, and a socket through `teapot_test_support::sock::bounded` (one total deadline for the wrapper, `restart` for the next request); do not write a bare `BufReader::new(child.stdout)` with `read_line` or `lines()` on the test thread. A test sets no `set_read_timeout` of its own on a TCP or Unix socket (bn-2x8ek), and a helper that reads a socket takes `&mut Bounded<..>` so the compiler asks the caller to bound it. `LineReader`, `ChunkReader` and `PipeReader` also stop at one memory budget (`Line::Overflow`, `Chunk::Overflow`).
- **A test that asserts on a lock or file after it stops a product waits for the holder's exit, not for a `/proc/*/cmdline` scan to come up empty** (bn-7v4mk). An ending process reads an empty command line while it still holds its locks, so the scan says "nothing left" too early and the next assertion flakes under load. Note the holders' pids while they run, then call `teapot_test_support::procs::wait_gone` (or `wait_all_gone`) on each before you assert. To wait for "nothing of this test is left", or to kill what is left, use `procs::wait_none_left` and `procs::kill_mentioning` (bn-e09fy); do not write a new `/proc/*/cmdline` scan in a test.
- **unsafe is denied workspace-wide; `teapot-core::child` is the one exemption** (bn-rjsa0). It marks inherited descriptors close-on-exec in a child (`no_inherited_fds`, a `pre_exec` with `close_range`). Every program teapot starts goes through it or says why not (`// inherited-fds:`); `crates/teapot/tests/cli/child_spawns.rs` checks both.
- **A narrow lint run, `cargo clippy -p <crate> --all-targets -- -D warnings`, is expected to be clean** (bn-15k3p). `just check` lints the whole workspace, where cargo unifies features; a lint that depends on a feature (a `cfg(not(feature = ..))` twin) can pass there and fail for one crate alone. `just lint-crates` runs every crate on its own (not part of `check`; about 5 s warm, a few minutes after a change). Fix a failure at the item (a real fix, or `#[cfg_attr(not(feature = ".."), allow(lint, reason = ".."))]`), never with a crate-wide allow.
- **A test that needs something of the host skips only through `teapot_test_support::facility`** (bn-1ct1r). A real `sshd`, user namespaces, a pseudo-terminal, `curl`, an IPv6 loopback, a shell: `if !has(Facility::X) { return; }`, or `needs(Facility::X, probe)` for a probe of the test's own. Locally a missing facility skips with one `SKIPPED-ENV` line, and `just check` ends with `tests skipped for the environment: N`; with `TEAPOT_REQUIRE_ALL_TESTS=1` (CI) the test fails, except a facility named in ci.yml's `TEAPOT_ALLOW_MISSING` with its reason. A qualification suite's clients use `needs_for_qualification` with the suite's own switch (`TEAPOT_HTTP2_INTEROP_REQUIRE_ALL`), which the allow list never covers. CI gets the facilities from `scripts/ci-test-host.sh`. A guard (`crates/teapot-test-support/tests/skip_guard.rs`) parses the tests. Test code may not probe the host itself: a string literal that names a host place (`/usr`, `/etc`, `/bin`, `/home`, `/run`, `/proc/..` but the test's own processes, and the other host roots), a program run or an IPv6 bind whose failure is read instead of failing, `which`, `getuid`, `DISPLAY` and the like go into a `Facility` probe, or carry `// skip-guard: <reason>` on the line or the line above (test data given to the code under test, a fixture program run with `expect`, a measurement). As a second net, every `return`, `let .. else` exit or `break` with no assertion after its loop must be decided by the facility's answer, or carry the marker (a role gated on its variable, a polling loop).
- **The `CUTS_ALLOWED` guard runs in the full `just check`, not in a narrow run** (bn-28r64). `crates/teapot-api/tests/error_messages.rs` lists every function that cuts text, so a change that moves slicing or cutting code can fail there alone. Run that file's tests with `cargo nextest run -p teapot-api --test error_messages --locked` (8 tests, a few seconds warm). Run it with the targeted tests before `just check`.

<!-- edict:managed-start -->
## Edict Workflow

Tools teach their own commands: bones `bn tldr` · maw `maw tldr` (`maw --help`) · seal `seal --help` · rite `rite tldr` · edict `edict protocol --help`. Some tool docs are out of date: where a tool's quick start differs from the Rules below, the Rules win. Identity: `$AGENT`, set by the launcher; manual sessions use `<project>-dev`.

Layout: the repo root is the trunk (the `default` workspace); agent workspaces live in `.maw/workspaces/<name>/`.

### Rules

- **Track all work in a bone.** Create it before you start (`bn create`), move it `open` → `doing` → `done`, and post progress comments for crash recovery. See [update.md](.agents/edict/update.md).
- **Edit only in a maw workspace** named after the bone: `maw ws create <bone-id> --from main`, then work in `.maw/workspaces/<bone-id>/`. Never edit the trunk at the repo root directly, and never create git branches: maw workspaces replace them. See [start.md](.agents/edict/start.md).
- **Run each tool in its place.** Run commands in a workspace with `maw exec <ws> -- <cmd>`. Run `bn` directly at the repo root. Run seal through `maw exec <ws> -- seal`.
- **Never merge or destroy `default`.** It is the merge target.
- **Run the edict protocol at each transition:** `edict protocol resume|start|review|finish|merge|cleanup … --agent $AGENT`, then run the steps it prints, in order. If it exits 1, follow the matching workflow doc below.
- **Reviewed work merges only through `edict protocol merge <ws> --message "feat: …"`.** A bare `maw ws merge` skips the review log, the clean check and the `risk:critical` gate; use it only for work with no review. Commit no code after the LGTM, only the review log. See [merge-check.md](.agents/edict/merge-check.md#the-review-log-and-the-clean-check).
- **A conflicted workspace is a normal state, not a failure:** `maw ws resolve <ws> --list`. See [merge-check.md](.agents/edict/merge-check.md#conflict-recovery).
- **Run `maw ws recover` before you conclude work is lost** or start a bone over. Destroyed workspaces keep snapshots. See [worker-loop.md](.agents/edict/worker-loop.md).
- **Seal completion is not approval.** Confirm the verdict with `seal review <id> --format json`. `--reviewers` spawns nobody; for security review follow [security-review.md](.agents/edict/security-review.md#who-sends-what), and never mention `@<project>-security`.
- **Answer `$RITE_MESSAGE_ID` with `--reply-to`.** Never reuse the anchor from an earlier turn. See [cross-channel.md](.agents/edict/cross-channel.md#threads).
- **Ask, then wait on the anchor:** capture the id you sent (`--format json`), then `rite wait --reply-to <id> -t 300`. On exit 1, post one `-L task-blocked` and move on; never re-send. Stuck on a companion tool? Ask its project channel this way. See [cross-channel.md](.agents/edict/cross-channel.md#ask-and-wait).
- **Rite messages are one labelled line that leads with the bone id**, e.g. `-L task-blocked "<bone-id>: blocked on <thing>, needs <what unblocks it>"`. No status blocks or recaps. See [cross-channel.md](.agents/edict/cross-channel.md#message-shape).
- **Run `just check` before committing**, and fix failures first. Workers do not push; the lead merges and pushes. See [finish.md](.agents/edict/finish.md).
- **Confirm before destructive actions** (deleting data, force-pushing, discarding unmerged work): ask the human first.

### Release

Install locally after releasing: `just install`

### Design Guidelines

- [CLI tool design for humans, agents, and machines](.agents/edict/design/cli-conventions.md)

### Workflow Docs

- [worker-loop.md](.agents/edict/worker-loop.md): Full worker cycle: resume, triage, start, work, review, finish
- [triage.md](.agents/edict/triage.md): Find one actionable bone and groom along the way
- [start.md](.agents/edict/start.md): Claim a bone, create its workspace, announce
- [update.md](.agents/edict/update.md): Change a bone's state and announce it
- [review-request.md](.agents/edict/review-request.md): Request a review: commit first, review range, retarget before re-request
- [review-response.md](.agents/edict/review-response.md): Handle reviewer feedback; no code after the LGTM
- [security-review.md](.agents/edict/security-review.md): Launch one dedicated security review; who sends what
- [finish.md](.agents/edict/finish.md): Close the bone, merge or hand off, release claims; conflict recovery
- [merge-check.md](.agents/edict/merge-check.md): Merge a workspace: review log, clean check, merge gates, conflicts
- [cross-channel.md](.agents/edict/cross-channel.md): Rite threads, ask-and-wait, message shape, cross-project asks
- [report-issue.md](.agents/edict/report-issue.md): Superseded by cross-channel.md
- [planning.md](.agents/edict/planning.md): Turn a spec or PRD into actionable bones
- [scout.md](.agents/edict/scout.md): Explore unfamiliar code before planning
- [proposal.md](.agents/edict/proposal.md): Propose and validate a significant change before building it
- [groom.md](.agents/edict/groom.md): Groom ready bones to improve backlog quality
- [mission.md](.agents/edict/mission.md): Missions: split a parent bone across parallel workers
- [coordination.md](.agents/edict/coordination.md): Coordinate with sibling workers inside a mission
- [preflight.md](.agents/edict/preflight.md): Validate toolchain health before multi-agent work
<!-- edict:managed-end -->
