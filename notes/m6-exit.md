# M6 exit record

**In progress.** The packaged-release qualification and milestone sign-off
are tracked in `bn-jyc2`.

## HTTP/2 race qualification

The 2026-11-26 decision on `bn-2nbm` defines the release contract. A successful
race submits all held terminal frames in one plaintext transport write on one
fresh HTTPS HTTP/2 connection. The serialized protocol token
`http2-single-packet` remains the compatibility name for this procedure.
[Plan section 9.9](plan.md#99-race-conditions-and-request-smuggling).

The focused checks used source at
`2a0f984a6a7e7311b78a01dfbd40bae1dd6633d2` with the qualification wording changes.
The driver test and lab fixture source blobs are unchanged from that commit.
The commands below ran with permission to bind the existing loopback fixture.

| Command | Result |
|---|---|
| `cargo test --offline --locked -p teapot-engine --lib h2::driver::release_tests::release_accounting_covers_short_write_boundaries_and_io_errors_without_retry -- --exact` | 1 passed |
| `cargo test --offline --locked -p teapot-engine --test lab_scripts h2_race::` | 13 passed |

- The driver boundary test uses a counted `AsyncWrite` that responds
  immediately. In the success case, the writer accepts all 180 bytes for
  twenty terminal DATA frames in one write.
  The test also counts one write attempt in every injected failure case
  and checks exact accepted-byte and stream accounting at short-write
  boundaries and after write and flush errors. An ambiguous write error
  leaves twenty ambiguous streams. The driver attempts no retry.
  [Driver test source](../crates/teapot-engine/src/h2/driver.rs).
- `twenty_stream_coupon_race_completes_only_after_one_twenty_frame_release`
  exercises the engine with a test PKI and ALPN `h2` over virtual TCP. It
  asserts one dial and one accepted connection. The peer observes all twenty
  request heads before any stream completes, then sees twenty complete
  streams, all body bytes and a trailer that spans HEADERS and CONTINUATION.
  The engine reports twenty answered streams, twenty terminal frames in one
  write, and twenty sent requests and pass units. The frame count describes
  `END_STREAM` frames in the release, which can also carry CONTINUATION
  frames. The surrounding suite checks cancellation and deadlines, peer
  stream limits and refusal, admission and pass checks, and cleartext
  refusal before connecting.
  [TLS VirtualNet suite source](../crates/teapot-engine/tests/lab/h2_race.rs).

The two witnesses cover the plaintext write boundary and HTTPS HTTP/2
stream behavior. Syscall counts, TLS record boundaries, TCP segmentation,
NIC packet boundaries and peer arrival timing are outside the guarantee.
The engine's `release_spread_ns = 0` describes a shared release timestamp.

## Storage qualification

The final exact 100,000-flow storage qualification on
`fb975af2a870129e7d33ba3a2ddb6365fcbb0acd` passed capture, integrity, disk
and memory gates. The unpaused arm sustained 7,180 flows/s, 43.6% above the
5,000 flows/s target, committed all flows in 13.93 s, and drained the search
backlog in 17.77 s. The segmented control reached 8,206 flows/s excluding
22.32 s of deliberate pauses and drained in 0.20 s. Project, warm-project and
backup verification were clean in both arms; peak project-plus-backup use was
984.5 MB or less and peak RSS was 159 MB or less.

Common body-text counts remain outside T4 and the broadest full result set
remains outside T5. The worst qualified unpaused case,
`body:"invalid credentials"`, took 1,742.98/342.88 ms for a cold/warm count
and 1,731.9/358.0 ms for all matches. The `detail=column` trigram index leaves
14,467 candidate flows for exact residual evaluation. Every answer matched
the generated truth; this is a bounded first-release latency limit, not a
correctness exception. M6.5 will compare body-only `detail=full`, distinct-body
candidate confirmation and a Tantivy exact-substring side index before any
storage-engine migration.

The qualification retained the load, CPU-pressure, sampling and external-work
gates. Global I/O PSI was informational because a freshly restarted Ghostty
reproduced high I/O PSI with idle NVMe; ten quiet project-device samples and a
transient benchmark cgroup supplied the storage-specific gate. Four excluded
attempts are preserved and do not contribute results. Exact method, hashes,
query timings and evidence paths are in
[the M6 performance record](m6-perf.md#final-quiet-device-storage-run-bn-26wq).
