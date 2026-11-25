# M6 detached attach at 100,000 persisted flows

Bone `bn-zff1`. On 2026-11-23, the release integration test seeded a real
project, started an engine, and attached the production TUI bridge. It checked
that the bridge held exactly 100,000 distinct flow IDs. This measures attach
through the bridge, not terminal paint or interaction.

```sh
TMPDIR=/home/bob/src/teapot/.maw/t9 CARGO_BUILD_JOBS=2 \
  cargo test --release -p teapot-tui --test sim \
  attach::release_attach_one_hundred_thousand_persisted_flows -- --ignored --nocapture
```

The observed attach took 0.964 seconds over 100 pages; the largest observed
snapshot-page server-frame payload was 388,284 bytes. Process RSS was 145,524 kB
and its high-water mark was 175,328 kB. These process figures include the test,
engine, bridge, and seeding work; they are not a TUI-only memory measurement.
The machine was a shared AMD Ryzen Threadripper 9970X system running Linux
7.2.8; the load average immediately after the run was 24.36, 17.19, 21.53.

After the timed attach, the same test switched to an initially empty tag
filter, applied one tag to all 100,000 stored flows, and waited for the view to
hold 100,000 distinct matching IDs after the burst became idle. The complete
test, including setup and that additional check, took 4.92 seconds; it did not
measure bulk reconciliation separately or require a gap to occur. A separate
socket test forces a 100,000-item outbox overflow and checks that a gap is
delivered while the stream remains open and idle.

The persisted project was
`/home/bob/src/teapot/.maw/workspaces/bn-zff1/target/attach-100k-GgmVZw/p`
on ext4. The test used the separate literal short runtime socket
`/tmp/tp-v4ZUbQ/teapot/f95b42093b2f3c47be7a97537589c365/control.sock`,
which the test removed on exit. The run used main
`556071b8fe35a3d726a5fe84a687510c966cebf0`, the replayed feature commit
`4aa53f1b26e22273995abcf0cb212d91de599052`, and the subsequent `crates/`
diff with SHA-256 `c2291cf5d0cbde368d1acc559515cf87c82cd5d4f790bbdaf89fc6369f402acd`.
The result is one shared-machine measurement, not a
latency guarantee or a rendering benchmark.

## Replay on 2026-11-25

On main `5333e02776d3`, replayed through `8a4b134beddd`, the same
release test passed with 100,000 distinct persisted flows and the subsequent
bulk-tag convergence. Initial attach took 1.069 seconds over 100 pages; the
largest server-frame payload was 401,284 bytes. The whole test process reported
147,404 kB RSS and 174,648 kB high-water RSS. The run took 4.78 seconds after
compilation, using `TMPDIR=/tmp`, three build jobs, and the same command above.
The two replay-integration changes present during the run had a combined
`git diff` SHA-256 of
`239f06e04855b9535068748d2909240f913e3f47d85bb2033ad7c42783360da0`;
they declare clearance jobs as not modifying flows and the lead test fixture as
modifying its flow. Load averages immediately afterward were 28.53, 36.98, and
30.94. These figures remain a shared-machine bridge measurement, not a paint
benchmark or latency guarantee.
