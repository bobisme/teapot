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

## Packaging rider provenance

The original packaging review, `cr-3ccdbz`, remains BLOCK at
`b07c76f0f2d752aca3061f844ce80e7ca577f2d3`. Its HIGH finding
(`th-vp17t1`) identified four rider-bearing packages whose upstream revision
was unchecked. The gate compared the rider text to the separate asupersync
package's licence while `asupersync-macros`, `franken-decision`,
`franken-evidence`, and `franken-kernel` could change revision. Their names
would still satisfy the notice and exception checks. The original Seal ledger
and the stale `bn-1qmz` workspace retain that record.

The fix in `da88a9e745899e81033872ca1cca1926aa19522a` landed on main in
`b631e20a3e697a6e3ddd94074bf9eea8aedab25b`. The validator and fault tests are
byte-identical to the fix at the review target
`d31cf5955cbbab187ee45bdac1f84dfcf47c36ae`. The validator checks every
selected rider crate's Cargo source, repository, version and upstream revision,
rejects a dirty revision, and allows a local path only for the explicit
vendored `ftui-core`. It compares the notice text with the published
asupersync crate's `LICENSE` and the SHA-256 pinned for all three selected
upstream revisions. Fresh downloads on 2026-11-28 yielded
`32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509`
for each file.
[asupersync 0.6.2](https://raw.githubusercontent.com/Dicklesworthstone/asupersync/a5d23e8dd2c8d776bd02e2da8e38e6296600e84c/LICENSE),
[asupersync 0.6.0 support crates](https://raw.githubusercontent.com/Dicklesworthstone/asupersync/f9e5c17e45939818eeb025f7c6ab440ca7f7174e/LICENSE),
[Frankentui 0.7.0](https://raw.githubusercontent.com/Dicklesworthstone/frankentui/798efa0bb746601cea78b75ad8bc859f738a6456/LICENSE).

The focused checks on that target passed on `x86_64-unknown-linux-gnu`.
`just package-check` checked a fixture archive against 374 third-party crate
versions and 17 rider crates. All eight packaging fault tests passed, including
altered source, repository, version and revision for each of the four support
crates and output withholding when the notices check fails.
`bash scripts/package-release-test.sh` passed the reproducibility, checksum,
and staged-input checks. All six release workflow tests passed. A fixture
packaged with `--check` and verified against its checksum sidecar is retained at
`/tmp/teapot-bn-25fa-checked-fixture-pvygy3ux/` with SHA-256
`9eb71e22a309b20130452362a1b52c482ad864b580e05db292a0896feaf9736d`.
The release packager invokes the same archive validator before exposing the
package directory, archive or checksum.

The retained historical archive matches its recorded SHA-256
`09083adb1adad0bf8272e16c11ba8652ede2a6ffa6db0c9796309a5800e0b910` and all
four archived documents match `b07c76f0`. The frozen review target rejects
that archive because its README differs. The fixture checks qualify packaging
on the reviewed source. `bn-jyc2` owns the built binary and installed
release archive qualification against the actual candidate commit.

On 2026-11-28, an independent native Daybreak reviewer recorded a packaging-only
LGTM as `teapot-security` in `cr-35x2bc` at
`d31cf5955cbbab187ee45bdac1f84dfcf47c36ae`. The review records the original
verdict and the subsequent review of this evidence note. Its persisted base
is `818e151488cb4436d9ce1f99f4ba2fc8b1712b61`. The Seal votes define the
packaging scope within that commit range.
For the actual release candidate, compare the packaging inputs to this
reviewed snapshot and run the archive and installation checks recorded by
`bn-jyc2`.
