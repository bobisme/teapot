# Release 1.1 qualification (bn-23n5)

The cross-feature suites of the 1.1 release (M6.5). Each feature has its own
suite (`cli-tests/m6_5_*.rs`, `lab-tests/m6_5_*.rs`, `oob*.rs`). These run
the features together in one project and check what no single suite can.
bn-1844 folds this note into `notes/m6-5-exit.md`.

## Where the suites are

All of them run in `just check` (no privilege needed).

| Acceptance | Test | File |
|---|---|---|
| Requests accounted for, scope and pass bounded | `every_1_1_feature_in_one_project_is_contained_and_leaks_no_canary` (containment half), `the_1_1_senders_stop_at_the_pass_ceiling_and_then_send_nothing` | `cli-tests/m6_5_release.rs` |
| Canary sweep | `every_1_1_feature_in_one_project_is_contained_and_leaks_no_canary` (sweep half) | `cli-tests/m6_5_release.rs` |
| SSH and QR open no network control port; engine identity | `ssh_and_phone_setup_open_no_network_control_port` | `cli-tests/m6_5_release.rs` |
| Help-alone agent trial | `the_{api,discover,tokens,oob,remote,phone}_guide_walks_*`, `every_m6_5_command_is_in_the_help_alone_trial` | `cli-tests/m6_5_release.rs` |
| M6.5 surface check (layout, "Slots") | `every_m6_5_command_has_exactly_one_surface_and_published_snapshots` | `cli-tests/m6_surface.rs` |

The layout planned `lab-tests/m6_5_containment.rs`, `leakage_m6_5.rs` and
`m6_5_help.rs`. One file took their place: the three share one world, and
one world is cheaper than three.

### The world

The built binary, a detached engine logging at `trace`, the testbed, an
out-of-band server in the test (DNS on loopback, a resolver that answers
nothing), a decoy listener at `127.0.0.2` that no pass or scope names, and
a pass with a `requests` ceiling for the testbed and the server's API.

In it, in order: `api import` of a file (a credential example in it) and of
a URL, `crawl start --from-api` (safe methods), a refused crawl of a
description on the decoy, `api infer`, `api diff`, `params discover`,
`token decode`, `crack`, `attack`, `edit --apply`, `sign --apply` with an
HMAC key and with a PEM key, `ssrf.oob` with `oob poll`, a scan saved with
`baselines save`, and the CI scan against it. Then `--remote` through the
fake ssh, every export and report, errors and help, a `SIGKILL` of the
engine and a restart.

### What containment checks

- Every request the testbed read is a flow the engine recorded as its own
  (`originated`), by method and path, and the reverse. Nothing went to any
  other port.
- The units the engine handed out equal the requests the testbed read. The
  out-of-band API spends no unit (`docs/oob.md`): the pass gates it by
  address only.
- The ledger stays under the ceiling. With a ceiling of 6, the 1.1 senders
  spend exactly 6, then each is refused and sends nothing.
- The decoy is never reached; its description is refused (`out-of-scope`).

### What the sweep checks

Canaries: the JWT and its signature, a cracked JWT, an HMAC key, a PEM
private key, two word-list words, an API description's credential example,
a key read here for `--remote`, and the out-of-band client secret.

None is in any output (results, errors, help), the audit log, the engine's
log at `trace` (where a panic goes), or any file under the world: reports,
the baseline export, HAR, curl and `HTTPie` exports, `api infer` output,
the fake ssh's argument log. The sweep runs after the engine is killed
and restarted, so it sees what a crash leaves. A canary is found raw, percent-encoded, hex, JSON
escaped, in base64, and with only its letters and digits (so a terminal
escape or markup between its halves does not hide it). The PEM key is
found from any 24 characters of its body, so a cut body counts.

Out of the content sweep: the project database (the private store; only
the API example is checked there, as it is masked at import) and the
test's own input files. A complete view of a flow (`flows show`, `flows
export --as curl|httpie|raw`) prints the bearer token a recorded flow
carries by design ("complete (not redacted), contains the credentials that
were sent"); the other canaries are checked there too.

## Platforms

Linux x86_64 with glibc is the one qualified platform for 0.2.0
(`notes/m6-5-layout.md`, "Platform"). These suites ran on:

| Machine | Kernel | libc | Rust | Result |
|---|---|---|---|---|
| The workstation (64 cores) | Linux 7.3.8 x86_64 | glibc 2.44 | 1.100.0 | all pass |

Limits:

- No other platform was run. macOS, Linux arm64, musl and Windows are not
  qualified; each needs its own bone (layout, "Platform").
- The suites read `/proc` (listening sockets, process trees, `pidfd`
  waits). They are Linux only.
- `m6_5_proxy_setup.rs` and `m6_5_proxy_qr.rs` serve a non-loopback
  address in a private network namespace (`unshare`). Where unprivileged
  user namespaces are refused they skip with a note. The walk here uses
  loopback for the LAN address.
- The real `sshd` tests of `m6_5_remote.rs` skip when `sshd` is not
  installed. The suites here use the fake ssh only.
- The browser suites (`bot-protection`, Chromium) are not part of this
  qualification.

## Findings

No leak was found.

Gaps for follow-up bones (not security):

- `token sign --apply` refuses a key under 16 characters
  (`unmaskable-secret`). A weak secret `token crack` finds is often that
  short, so the guide's crack step cannot be followed by an apply with the
  found key. The `tokens` topic does not say so.
- `crawl start --wait` exits 0 when the pass stopped it (`state`
  `pass-stop`, documented in `crawl.rs`). An agent that reads only the exit
  code takes a stopped crawl for a finished one.

## Cost

About 14 s for the combined world alone, most of it the blind check's
window and storage delay. The other tests take 1 to 3 s each. They run
side by side with the rest of `just check`.
