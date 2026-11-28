# M6.5 body-text index decision (bn-1u2z)

Status: design decision recorded. Two wholly quiet control/full pairs ran in
opposite orders on the frozen 100,000-flow workload. **Adopt body-only SQLite
FTS5 `detail=full` as the M6.5 implementation direction**, subject to a
separate v12 migration and installed qualification. Reject a Tantivy side
index for this milestone; defer the distinct-body confirmation path. This
note makes no production schema change. The earlier diagnostic runs below
are **not qualified release evidence**.

## Question and frozen workload

The M6 `detail=column` FTS5 index keeps trigram presence but no positions.
Common text therefore creates many candidate *flows* that the evaluator must
confirm after joining body links. The qualified M6 run on the exact
`store_100k` corpus sustained 7,180 unpaused flows/s, and the remaining
misses were text T4/T5, not wrong answers ([M6 performance](m6-perf.md#final-quiet-device-storage-run-bn-26wq)).

The control is the original `store_100k.rs` source SHA-256
`6832743b853d133751ea294d1a64485773a6b5e65c32f913acd25bd9d66c3861`
and `Cargo.lock`
`214cf0f6a8c5fd9aa482c21fae033632d9a5a191a9add8d6df22da22fa0f3fed`.
Its binary in this workspace is SHA-256
`c4ab8c6d068d74796a6a925026fc424ec250dfb815a23c05a3197c51a5b1fa46`.
The alternative uses the same generator, eight capture threads, 100,000
flows, 25% body scale (165 MB), enabled readers and indexer, no pacing or
segmentation, and the 12 GB disk guard. It changes only the body FTS table to
`detail=full` and compiles body terms to quoted FTS5 phrases; URL and header
indexes stay as they are. Its benchmark binary is SHA-256
`fc08269409c8b006cee3bf4de838c79ae4eab8a34202744d6691cc09ce4e14ac`.
The experimental benchmark source SHA-256 was
`5c171addef961435a08272ca61e40c30e3a46300529e11085604fda2d8c52143`;
its body-FTS SQL SHA-256 was
`12a8ddbd5bfd618fc277361e90e0e964a951da4219ab84022d3675542e212798`.
The experiment uses a separate build feature and schema definition; that
feature is **not a production migration**. Its complete source diff is
[preserved as a patch](../experiments/bn-1u2z/alternatives.patch) and was
removed from the ordinary crate source before handoff, so an all-features
product build cannot accidentally select the experimental schema.

## Diagnostic 100,000-flow run

These single runs did not pass the ten-second host and device preflight from
the M6 qualification. The control started at load1 10.11 and ended at 35.57
with CPU PSI 1.13; `detail=full` started at load1 10.06 and ended at 6.24.
The large differences in cold cache timings are not an engine comparison.

| Measure | `detail=column` control | `detail=full` body |
|---|---:|---:|
| Generator answers | all checked answers correct | all checked answers correct |
| Unpaused capture | 5,753 flows/s | 5,518 flows/s |
| Drain after final commit | 17.48 s | 20.30 s |
| `body:"invalid credentials"` T4 count, cold/warm | 9,028.14/351.90 ms | 508.93/19.30 ms |
| Same T5 all, cold/warm | 2,446.7/377.5 ms | 943.5/41.6 ms |
| `body:"add to basket"` T4 count, cold/warm | 1,590.89/99.99 ms | 319.12/11.07 ms |
| Same T5 all, cold/warm | 1,493.7/99.5 ms | 613.2/21.4 ms |
| Peak project plus backup disk | 984.2 MB | 1,180.1 MB |
| Body FTS pages | 134.4 MB | 232.7 MB |
| Peak process RSS | 152 MB | 154 MB |

`detail=full` can make a phrase an exact covered-body hit, avoiding residual
flow hydration. The body FTS alone grew 98.3 MB (73.1%); the whole project
grew about 98 MB. The focused evaluator, binary-body, cut-text, and partial-body
restart tests pass with that experimental schema. SQLite's
[FTS5 reference](https://www.sqlite.org/fts5.html) defines the trigram phrase behavior and
explains why `detail=column` cannot run a phrase with longer tokens. The
diagnostic cold T4 count is still just over the 500 ms target and the
capture comparison is not qualified; neither an adoption nor a regression
claim follows from this pair.

### Qualified control-first pair

After the failed 600-second preflight below, a second attempt found ten quiet
seconds for each of its first two arms. During both complete arms, CPU PSI
`some avg10` remained 0.00 and load1 stayed below 5.3. Both exited 0,
matched the generator's checked answers, and verified project and backup.
The order was control then full. The reverse-order pair follows below.

| Measure | Control | Body `detail=full` |
|---|---:|---:|
| Unpaused capture | 5,538 flows/s | 6,576 flows/s |
| Send-to-commit p95 | 505.35 ms | 504.70 ms |
| Indexed at final commit | 7,691 | 6,776 |
| Index backlog peak | 92,510 | 93,374 |
| Drain after final commit | 18.15 s | 22.44 s |
| `body:"invalid credentials"` T4 count, cold/warm | 2,926.45/350.35 ms | 396.10/19.19 ms |
| Same T5 all, cold/warm | 3,003.6/371.3 ms | 755.4/42.4 ms |
| `login` T4 count, cold/warm | 1,850.50/129.15 ms | 601.15/55.26 ms |
| Peak project plus backup disk | 983.2 MB | 1,181.0 MB |
| Peak RSS | 157 MB | 149 MB |

Body-specific T4/T5 passed in the full arm, but bare `login` still misses T4
because the URL index retains candidate-only `detail=column`. The full arm's
drain was 4.29 s longer. Its faster capture in this order is not yet an
attributable benefit: the pair does not cancel order or cache effects.
The raw qualified control/full log SHA-256 digests are
`212808df06b7302b42773eccb830f1bda50a723fdc16d5d71c9a9119d62e7fe7`
and `5955c02c133112bc2e405cc4e812e380c94e190242b9c59d61737e2722388472`;
their one-second host-sample digests are
`38780fdf02e94661626ce8775f49c5fd53a34b6fff662f99321edd2ea78f792e`
and `d1943ac964258e32a93527b1a1dd01501b78ffa8c7a55aeacdf8ec6bed59f688`.
These files are retained in
[`experiments/bn-1u2z/evidence.tar.gz`](../experiments/bn-1u2z/evidence.tar.gz)
under `evidence/repeat-2/`.

The next full arm did start after a valid ten-second preflight and exited 0,
but the one-second samples show CPU PSI `some avg10` rising to 3.8 from roughly
second 51 through the end of its 80-second process. Its 7,023 flows/s capture
and 19.94-second drain are retained as phase observations, but the whole arm
is excluded from the qualified query comparison because the later primary
window was not quiet. Its raw log and host-sample SHA-256 digests are
`88189c80c63eb24be285a2695d323261bea2402a0e5dd587ae4c9d6367be6f2c`
and `f99170351f5f233df5340ba14922363dd82c001d418c9d9cd2d9dbf22fb86e0a`.

A fourth, final-control arm passed its preflight and stayed at CPU PSI 0.00
throughout. It sustained 7,459 flows/s, drained in 17.61 s, and verified the
project and backup. Its common-body count was 2,034.18/360.65 ms cold/warm.
Its raw log and host-sample SHA-256 digests are
`a01202f5ecb7be600e8adcc27241723293b775e734f6737e89fd117a1d4cba67`
and `31d02950773af3cf367cebd00b4faa61c1a312882320bb72370d7e17853e2220`.

A replacement full arm also passed preflight and exited 0, with 6,873
flows/s capture and a 19.24-second drain. CPU PSI jumped to 3.04 from about
second 21 through second 54, covering index drain and later query work. It is
excluded from the full-run comparison. Its log and host-sample SHA-256
digests are `5d3c960458245d58856aaec15b1b23f1124e394f142de4a2bc439097c6398280`
and `5f0fcf585f54f3573d98b99942fc26b4646d9c2701dc30bc94a8bdae8b7ec6fc`.
The idle controller was stopped before a sixth control arm started. A later
quiet window allowed the reverse-order replacement pair below.

### Qualified full-first pair

After the owner provided another quiet window, both arms passed the ten-second
preflight and stayed quiet for their entire runs: CPU PSI `some avg10` was
0.00, peak load1 was 4.97 for full and 4.48 for control. Both exited 0,
matched the generator's checked answers, and verified the project and backup.
The order was full then control, completing a balanced pair in each order.

| Measure | Body `detail=full` | Control |
|---|---:|---:|
| Unpaused capture | 7,079 flows/s | 7,233 flows/s |
| Send-to-commit p95 | 330.75 ms | 321.41 ms |
| Indexed at final commit | 6,201 | 6,424 |
| Index backlog peak | 93,849 | 93,631 |
| Drain after final commit | 20.28 s | 18.01 s |
| `body:"invalid credentials"` T4 count, cold/warm | 404.47/18.24 ms | 2,036.50/330.26 ms |
| Same T5 all, cold/warm | 756.9/41.7 ms | 2,017.0/351.7 ms |
| `body:"add to basket"` T4 count, cold/warm | 251.98/10.96 ms | — |
| Same T5 all, cold/warm | 474.4/21.8 ms | — |
| `login` T4 count, cold/warm | 600.80/54.66 ms | — |
| Peak project plus backup disk | 1,179.6 MB | 985.2 MB |
| Peak RSS | 161 MB | 158 MB |

The raw full/control log SHA-256 digests are
`4fefe1c7235f07a50918fc32c381563ef562d43340a7a0ab831124d0ac428f6f`
and `8daaff4554c060ca9b3a21e45477472bd4a9db3c517de80d32d24ec5ffa5e0c4`;
their one-second host-sample digests are
`33ab89fd712f0c620fec30816bcf9d674c5252486636b2e7d6c505640c66324e`
and `ca88d6c9291934c5dc67db65b807e1865a948b2daf950b050ffd99398824ae85`.
These files are retained in the same archive under `evidence/repeat-2/`.

Both qualified full arms exceeded the 5,000 flows/s capture floor and met the
body-specific T4 count (<500 ms cold, <50 ms warm) and T5 all (<1,000 ms cold,
<250 ms warm) targets. They did not make bare `login` meet T4; URL and header
terms still use the current candidate index. The full index added about
195 MB (20%) to peak project-plus-backup disk and 2.3–4.3 seconds to drain.
Capture varied by run order and host state: the first pair measured
5,538→6,576 flows/s, the reverse pair 7,079→7,233 flows/s. These support the
capture floor, **not** a claim that either index increases capture throughput.

## One confirmation per distinct body

A separate Rust probe queries the control's FTS candidate **body IDs**,
decodes each distinct body once with the production extraction routine,
confirms the exact substring, then joins confirmed bodies to `body_links`.
For `invalid credentials`, 2,890 distinct candidate bodies produced 14,467
flow hits; for `add to basket`, 5,236 bodies produced 5,236 flow hits. On
several warm probe runs, the complete confirm-and-join path was roughly
43–83 ms and 88–141 ms respectively. These are isolated query timings,
not T4/T5 UI timings. The body-once arm shares the control's capture and
index footprint, but integrating this path with arbitrary filter expressions
would add query-planning and temporary-result work.

## Tantivy side-index probe

Tantivy 0.26.1 indexed 76,808 distinct text bodies from the same SQLite
project in 1.1–2.3 s, producing about 17–25 MB of side-index files. Its
built-in [n-gram tokenizer](https://docs.rs/tantivy/0.26.1/tantivy/tokenizer/struct.NgramTokenizer.html)
sets every token position to zero, so Boolean trigram matches are candidates,
not exact substrings. The probe confirms each candidate against the same
decoded body text before following links. A synthetic `abc xyz bcd` document
is a candidate for `abcd` but fails exact confirmation. The probe's tested
flow-ID sets match the SQLite body-once sets, not merely their counts.

On warm diagnostic runs, the Tantivy candidate-confirm path was roughly the
same speed as the SQLite body-once path; it did not show a useful query win.
These timings do not include live side-index maintenance concurrent with
capture. A side index needs a cross-store publication rule. The probe embeds
a fingerprint of SQLite schema version, index watermark, and every
`body_index` row in the Tantivy commit payload. Reopening an unchanged project
verifies that fingerprint and document count. On a copied project, deleting
body ID 2, reinserting it as 81787, and moving its link makes the old side
index refuse with a stale-fingerprint error. Rebuilding from SQLite restores
the expected flow-ID sets. A SQLite backup has no Tantivy directory; the
probe refuses the missing side index, then rebuilds and verifies from the
backup. This demonstrates safe *fallback/rebuild* behavior for these cases,
not a complete incremental production protocol. For live updates, a query
would have to use SQLite until the side index's committed generation is
known to cover it;
[Tantivy reader reload](https://docs.rs/tantivy/0.26.1/tantivy/enum.ReloadPolicy.html)
is not synchronized with `IndexWriter::commit()` by default.

Changing a copied project's `index_state.watermark` from 100000 to 99999
also made the old side index refuse its fingerprint. Rebuilding it from
SQLite restored matching flow-ID sets. This tests a stale commit generation,
but still does not establish a live incremental publication protocol.

## Migration and operating cost

`detail=full` is still one SQLite project database, so the current SQLite
backup, foreign-key checks, FTS integrity check, and index watermark can
remain a single recovery unit. A v12 migration would have to replace the
schema-11 contentless body FTS table **and backfill it from authoritative
blobs**, because the old FTS table does not retain body text. The existing
chunk overlap, coding key, binary/cut handling, body deduplication, and
`body_text_forget` trigger must be preserved. Migration must run under the
engine lock, be crash-atomic, fit the disk guard with old/new FTS and WAL
present, and leave the watermark/query answers exact before the engine serves
requests. This work belongs in an explicit implementation bone if full FTS
is adopted; the benchmark feature is not the migration.

Confirm-once needs no persisted schema change but adds a query-time distinct
body stage and a temporary result set. It may decode thousands of bodies per
common text query, so the small probe times do not establish T4/T5 for all
filter expressions or concurrent readers.

Tantivy's side index is smaller than the full SQLite body FTS in this corpus,
but it becomes a second durable state machine. The prototype's whole-table
fingerprint makes stale/missing indexes fail closed and allows a safe rebuild;
it does not provide the incremental generation fence, live-update fallback,
or background repair required for a production side index. A SQLite backup
alone cannot include it unless backup and restore gain an explicit sidecar
protocol. A side index also requires a separate verification result instead
of treating SQLite's `integrity_check` as proof of both stores.

## Decision and remaining implementation qualification

The two quiet pairs support adopting `detail=full` **for body text only** as
the M6.5 design. It fixes the measured common-body T4/T5 misses while meeting
the capture floor and keeping SQLite as the sole durable store. The disk and
drain costs above are accepted design tradeoffs, not a production rollout.
The production schema stays at version 11 until bn-3mos adds an atomic
version-12 migration, complete backfill,
disk guard, exact answer and recovery tests, and an installed 100,000-flow
qualification. It follows the shared schema layout in bn-204y. The
M6 index remains the released baseline until that work lands. URL/header and
bare-text performance remain separate issues.

The body-once probe did not exercise the complete query planner or installed
T4/T5 path, so it remains a possible future optimization rather than the
M6.5 choice. The Tantivy prototype used candidate trigrams plus exact
confirmation and demonstrated stale-index refusal/rebuild for representative
state changes. It did not implement a positioned exact-substring index or a
live commit-watermark publication protocol, and its representative warm
queries were not faster than body-once SQLite. Those missing mechanisms and
the second durable store outweigh its smaller side-index footprint for this
milestone. This is a **reject for M6.5**, not a claim that a production Tantivy
side index was fully qualified.

The first preflight ran for 600 one-second samples on 2026-11-28. Only 72
individual samples passed all gates; the longest quiet stretch was six
seconds, so no benchmark arm started. Load1 ranged from 4.48 to 75.78 and
CPU PSI `some avg10` reached 45.74. The raw preflight JSONL is retained in
the evidence archive under `evidence/initial-preflight/`;
its SHA-256 is
`a94681586db0e3a4d73c9bb396c1828a1c0006accb0e1a261c0a76461d8f82d3`.

Raw diagnostic logs are retained in the evidence archive under
`evidence/diagnostic/`.
The disposable project remains only in this workspace's
`target/store-100k-bench/`. No benchmark evidence was copied to `/tmp`.
The control and full raw-log SHA-256 digests are respectively
`0b9d08f77da5210be06153aa871d5efae3e1007b71bd6334d529faa12aede2ff`
and `406e16981b169fbbae1b5535418503bfbf594530ee5df9c03a05b6f4bc04bacd`.
