
# M1: storage benchmark at 100,000 flows

Bone bn-2js. Plan 6.6 says the store is benchmarked with 100,000 flows, mixing
browsing with fuzz output that is 80 % duplicate bodies. Review 2's figures
were estimates; these are measurements.

**Result in one paragraph.** Capture, `get`, body reads, backup, verify and the
indexed filters are fast. Three things contradict the design: (1) the WAL
never restarts while capture is running, so it grows by 25 to 65 KB per flow
(over 1.3 GB at 45,000 flows, which is why the benchmark needs pauses to stay
inside 1.5 GB); (2) the indexer manages about 2,000 flows/s, below the 5,000
flows/s the plan wants capture to sustain, so under a long burst the body index
falls far behind; (3) every body search also decides every binary-body flow in
memory (4,978 here), which costs 250 ms warm and 1.6 to 3.7 s cold whatever the
needle. Follow-up bones are proposed at the end; nothing in the store was changed.

## How it was measured

- Program: `crates/teapot-store/benches/store_100k.rs` (a bench binary,
  `harness = false`; it does nothing under `cargo test`).
- Command (what the numbers below used):

  ```
  STORE_BENCH_SEGMENT=1000 STORE_BENCH_BODY_PERCENT=25 \
    cargo bench -p teapot-store --bench store_100k --locked
  ```

  The run with no knobs (`STORE_BENCH_BODY_PERCENT=25` only) is the "stock"
  run; it stops itself at the disk guard (below). Other knobs are in the file's
  header: `STORE_BENCH_FLOWS`, `_THREADS`, `_PACE`, `_MAX_MB`, `_INDEXER`,
  `_READERS`, `_CHECKPOINT`, `_KEEP`.
- Machine: AMD Ryzen Threadripper 9970X (32 cores, 64 threads), 125 GB RAM,
  NVMe (`/home`), Linux 7.2.8, rustc 1.100.0, release build, SQLite 3.50
  (bundled by rusqlite), 2026-11-19. **The machine was not idle**: other
  workers were building and testing. Load average at the start of the six runs
  was 9.9 to 14, and CPU pressure (PSI, `some`) stayed under 1 % at the start
  of each run. The spread below is partly that.
- Path: the real writer (default `WriterConfig`: 50 ms or 500 records) and the
  real indexer (default `IndexerConfig`), 8 capture threads sending whole flows
  (start, heads, bodies, end) through `Sender`, plus one reader thread working
  all the time (one call every 5 ms, round robin over five calls).
- Data lives in `target/store-100k-bench/` of the workspace (NVMe, not `/tmp`)
  and is removed at the end, also on failure. A disk guard
  (`STORE_BENCH_MAX_MB`, 1500) stops and removes the run if the directory passes
  1.5 GB. **Peak in the three reported runs: 1,450 MB** (the project, 725 MB,
  plus its backup, 725 MB, together; the project plus WAL peaked at 982 to 1,116
  MB during capture).
- Cold means: every file of the project synced and dropped from the page cache
  with `posix_fadvise(DONTNEED)` (no privilege needed; a check at the start
  shows 128 MB of `project.db` reading in 51 to 68 ms cold against 4 to 5 ms
  warm) and a new connection. Warm is the median of 5 more calls on that
  connection (2 when a call takes over 2 s).

### The corpus (deterministic: flow `i` is the same every run)

100,000 flows, 14 hosts. 60 % fuzz output, 40 % browsing.

| Part | Share of flows | What |
|---|---|---|
| Browsing HTML | 18 % | 12 hosts (a few busy), unique bodies, log-uniform size |
| Browsing JSON | 10 % | unique, 6 % of them `POST` |
| Scripts | 4 % | `text/javascript`, unique |
| Images | 5 % | random bytes behind a PNG header: binary |
| Gzip HTML | 2 % | `Content-Encoding: gzip` (stored blocks, so the stored size is the plain size) |
| Redirects, 304, 404, 5xx | 1 % | |
| Large bodies | 0.1 % | 300 to 500 KB, half text, half binary: stored as blob files (87 files, 36 MB) |
| Fuzz | 60 % | 4 endpoints on 2 hosts, a unique payload in every request; 80 % of the answers are one of 30 fixed pages (identical bytes), 20 % are such a page with the payload reflected |
| Replays / `Authorization` | 0.5 % / 2 to 5 % | origin `replay`; header present |

Durations run from 5 ms to 5 s. Overall 81,786 distinct bodies in 200,000
messages (48,475 body links go to a body already stored). **Body sizes were
scaled down to 25 %** of the generator's base sizes (the large bodies are not
scaled) to fit the 1.5 GB limit: mean body 1,452 B, 165 MB of body bytes sent.
The text index is about 1.1 to 1.3 times the text it indexes, so a corpus with
the web's usual sizes would put the project near 2 GB; the sizes below scale
mostly with body size (body index) and with flow count (header index).
Vocabulary is synthetic (3,000 pseudo-words), which makes the trigram index
smaller than natural text would.

### Targets

The plan has few numbers for the store. The ones used, and where they come from:

| # | Target | Source |
|---|---|---|
| T1 | Capture sustains 5,000 flows/s | plan 14 and spike 2: "5,000 events a second" |
| T2 | A record waits at most the 50 ms window plus its commit | plan 5.4 and bn-2m6: "every 50 ms or 500 events" |
| T3 | Indexer keeps up with capture; "a new flow may take a moment to become searchable" | plan 6.6. No figure, so: backlog empty within 10 s of the last commit, and index rate at least T1 |
| T4 | A page of 100 and a count answer in 50 ms warm and 500 ms cold | spike 2: 50 ms p95 key to paint. The cold figure is mine |
| T5 | Loading all matches (the TUI table, plan 10.2) in 250 ms warm, 1 s cold | mine |
| T6 | `get` and a body read in 5 ms | mine |
| T7 | Readers during capture: p99 inside 50 ms | spike 2 |
| T8 | Backup and verify | no plan figure; reported only |
| T9 | Sizes | no plan figure; reported only |

## Results

Three full runs. Where a figure has three values they are runs 1, 2 and 3.

### The capture path (T1, T2)

| | Result |
|---|---|
| Capture rate, indexer running | 11,149 / 10,412 / 8,374 flows/s (sending plus commit, 18 / 17 / 14 MB/s of body). **T1 met, 1.7 to 2.2 times the target.** In the stock (unsegmented) runs, flows were started at 9,000 to 11,000/s until the disk guard stopped them |
| Generator alone | 2 us a flow, 480,000 to 580,000 flows/s on one thread: not the limit |
| Commits | 1,100 of 482 records; commit time p50 1.7 ms, p95 7.8 to 11.4 ms, p99 10.8 to 23.9 ms, max 16 / 189 / 405 ms (sampled; some batches missed) |
| Send to commit (every 10th flow), p50 / p95 / p99 | 46 / 92 / 107 ms; 45 / 89 / 155 ms; 51 / 174 / 389 ms |
| Full-queue events | 0 (backpressure never needed) |

**T2: p50 met (45 to 51 ms against 50 ms plus a 2 ms commit); p95 and p99 missed**
(89 to 174 ms and 107 to 389 ms, up to 7.8 times the window). The senders ran
flat out, so records also waited behind the batch being written; the long
tails line up with the long commits (189 and 405 ms), which are the runs where
the machine was busiest. Not investigated further.

### The WAL (contradicts the design: see finding 1)

Stock run, no pauses, indexer on, three runs: the WAL passed 1,013 / 1,279 /
1,180 MB at 44,877 / 53,935 / 50,452 flows, and the disk guard stopped each run
at 1,504 to 1,565 MB with a WAL of 1,349 to 1,409 MB. The WAL grows in a
straight line, about 25 to 30 KB per flow in capture alone and 65 KB per flow
with the indexer, so 100,000 flows would need 2.5 to 6 GB of WAL against a
final database of 689 MB. A run of 30,000 with no indexer, no readers and no
checkpoint help had the same growth (664 MB), and at 200 flows/s too (49 MB for
2,000 flows). To finish at all the benchmark stops every 1,000 flows and waits
until the writer and indexer are idle and a passive checkpoint has copied the
whole WAL (99 pauses; `STORE_BENCH_SEGMENT`); the WAL file then peaks at 259 to
392 MB (a WAL file keeps its high-water size) and the log restarts.

### The indexer (T3)

| | Result |
|---|---|
| Backlog when capture ended (segmented) | 1 % (a pause drains it every 1,000 flows) |
| Index rate | the 99 pauses took 47.8 / 50.3 / 60.0 s for 100,000 flows with the writer otherwise idle: **about 2,100 / 2,000 / 1,700 flows/s. T3 missed by 2.4 to 2.9 times** (against 5,000) |
| Stock run | 334 / 449 / 414 flows indexed when the guard stopped it, with 44,000 to 54,000 flows started: the indexer got 2 % of the writer while capture was saturated (as designed), and the backlog grew with the burst |
| Drain after the last commit | 0.6 / 0.7 / 1.0 s (small only because of the pauses) |
| Indexer batches | 2,554 to 2,556, max 48 / 70 / 169 ms |

### Size on disk (T9)

After a clean shutdown (WAL truncated), all three runs within 0.1 %:

| | MB |
|---|---|
| `project.db` | 689 |
| `blobs/` (87 files over 256 KB) | 36 |
| Whole project | 725 (7.3 KB per flow) |
| Body text index (`body_text_data`) | 231 |
| Header and URL text index (`flow_text_data`) | 180 |
| `blobs` table (inline bodies) | 129 |
| `messages` | 66 |
| `flows` | 34 |
| All other indexes and tables | under 20 |

The two text indexes are 411 MB, 60 % of the database. The header and URL index
costs 1.8 KB a flow whatever the body size. WAL while capturing (segmented):
259 to 392 MB peak, 0 after shutdown.

### List, count and search (T4, T5)

Run 1 (runs 2 and 3 are within the ranges given). `list 100` is the first page
newest first; `all` is every match in one call (what a TUI table loads); ms.
"Scanned" is rows SQL selected that the call looked at.

| Filter | Matches | list 100 cold | warm | count cold | warm | all cold | warm | Scanned |
|---|---|---|---|---|---|---|---|---|
| (none) | 100,000 | 0.5 | 0.1 | 25 | 0.7 | 921 | 72 | 100,000 |
| `status:5xx` | 4,841 | 209 | 7.2 | 0.9 | 0.2 | 206 | 10 | 4,841 |
| `status:404` | 9,851 | 1.9 | 0.1 | 1.7 | 0.2 | 296 | 12 | 9,851 |
| `not status:200` | 24,685 | 1.2 | 0.1 | 17 | 1.3 | 405 | 24 | 24,685 |
| `host:api.target.test` | 30,118 | 454 | **46** | 16 | 4.7 | 482 | 61 | 30,118 |
| `host:*.target.test` | 60,303 | 471 | **49** | 32 | 8.1 | 520 | 106 | 60,303 |
| `method:post` | 30,944 | 1.3 | 0.1 | 6.5 | 0.7 | 428 | 28 | 30,944 |
| `time:>1s` | 4,882 | 220 | 7.7 | 0.8 | 0.1 | 214 | 11 | 4,882 |
| `time:>1s time:<2s` | 3,880 | 183 | 7.0 | 0.8 | 0.1 | 186 | 8.6 | 3,880 |
| `is:replay` | 478 | 4.1 | 0.1 | 0.2 | 0 | 24 | 0.8 | 478 |
| `path:/api/v1/items/42` | 39 | 3.9 | 0.1 | 0.2 | 0.1 | 0.9 | 0.1 | 39 |
| `type:html` | 57,131 | 0.8 | 0.1 | 487 | 26 | 482 | 48 | 57,131 |
| `header:authorization` | 3,845 | 431 | 30 | **963** | 92 | **959** | 84 | 8,735 |
| `url:items/42` | 398 | 440 | 30 | **797** | 65 | **811** | 57 | 5,376 |
| `login` (URL, headers, bodies) | 16,651 | 636 | **53** | **2,061** | **336** | **1,899** | **315** | 21,629 |
| `body:"zxqv-canary"` (15 flows) | 15 | **1,722** | **262** | **1,632** | **279** | **1,615** | **267** | 4,993 |
| `body:"invalid credentials"` | 14,467 | 618 | 48 | **1,865** | **328** | **1,921** | **307** | 19,445 |
| `body:"add to basket"` | 5,236 | 596 | 42 | **1,838** | **316** | **1,933** | **296** | 10,214 |
| `body:"no-such-needle-anywhere"` | 0 | **1,592** | **264** | **1,590** | **281** | **1,651** | **262** | 4,978 |

Spread over the three runs, warm medians move by up to 10 % (most under 5 %);
cold figures by up to 30 % and one outlier each in runs 2 and 3
(`body:"no-such-needle-anywhere"` list 100 cold 3,687 ms; `time:>1s` list cold
666 ms and all cold 3,428 ms), both with the machine busy. Every filter with a
known answer returned exactly the generator's count (`ok` in the program's
output); the counts are exact (no scan limit was hit).

Against T4 (page and count: 50 ms warm, 500 ms cold) and T5 (all: 250 ms warm,
1 s cold), all in bold are misses:

- **Met:** the column-only filters except host (status, method, time, replay,
  path), `type:html` list, and `header:authorization` / `url:` list 100 warm.
  Cold list 100 for `status:5xx`, `time:` is 183 to 229 ms, inside 500 ms.
- **`host:` list 100, warm 44 to 49 ms: met, with 2 to 12 % to spare.** Cold
  454 to 519 ms: borderline (met on two runs, missed on one by 4 %).
- **`login` list 100 warm 52 to 53 ms: missed by 4 to 6 %.**
- **Everything that goes through the text index misses on count and all:**
  count 797 to 2,061 ms cold and 65 to 336 ms warm; all 811 to 2,325 ms cold,
  57 to 315 ms warm. Worst, `body:` with a needle that is rare or absent:
  list 100 takes 1.6 to 3.7 s cold and 245 to 270 ms warm (5 times T4).
- **`type:html` count cold 447 to 589 ms:** missed on one run by 18 %, met on
  the others; it is a table scan.

### `get` and body reads (T6): met

| | Cold (cache dropped) | Warm |
|---|---|---|
| `get` one flow | p50 0.38 ms, p99 1.2 ms | p50 0.01 ms |
| `read_body` inline (up to 64 KB) | p50 0.63 ms, p99 1.0 ms | p50 0.30 ms, p99 0.74 ms |
| `read_body` blob file (300 to 500 KB, 64 KB read) | p50 0.87 ms, p99 1.2 ms | p50 0.67 ms, p99 1.0 ms |
| `read_body` gzip, decoded | p50 0.67 ms, p99 1.0 ms | p50 0.38 ms, p99 0.82 ms |

### Readers while the writer is under load (T7)

Run 1 during capture (n = 847 each) and, in brackets, run 3. One call every
5 ms against a project of up to 100,000 flows, p50 / p99 in ms:

| Call | p50 | p99 |
|---|---|---|
| list newest 100 | 0.29 | 0.57 |
| `get` | 0.06 | 0.24 (0.21) |
| count `host:api.target.test` | 2.80 | 6.4 (5.6) |
| list 100 `status:5xx` | 4.3 | 9.1 |
| list 100 `body:"invalid credentials"` | 34 | **65 (68)**, max 72 to 192 |

**T7: met for every call except the body search, whose p99 (65 to 70 ms) is 30 to
40 % over.** No reader call failed and the writer was never stalled by a reader
(0 busy retries). Readers while the indexer drains show the same shape. These
calls ran against a growing database, so they are smaller than the 100,000-flow
figures above.

### Backup and verify (T8)

| | Run 1 / 2 / 3 |
|---|---|
| `projects backup` (snapshot of 689 MB plus 87 blobs; cold) | 0.73 / 1.79 / 2.67 s |
| `projects verify`, cold cache | 6.5 / 8.1 / 6.9 s |
| `projects verify`, warm | 3.7 / 3.8 / 3.7 s |
| `projects verify` of the backup | 3.8 s (run 1), clean |

Verify rehashes 96 MB of body bytes in 81,786 rows and 87 files, and found no
problem in the project or the backup. The cost is mostly the blob rows (about
45 us a row warm).

## Verdict per target

| Target | Verdict |
|---|---|
| T1 capture 5,000 flows/s | **Met**: 8,400 to 11,100 flows/s (1.7 to 2.2 times), with the indexer running |
| T2 record waits at most window plus commit | **p50 met; p95 and p99 missed** (up to 3.5 and 7.8 times the window) under saturation |
| T3 indexer keeps up | **Missed**: about 2,000 flows/s, 2.4 to 2.9 times short of 5,000; backlog empty within 1 s only with pauses |
| T4 page and count, 50 ms warm, 500 ms cold | **Missed** for every text-index filter (`login`, `header:`, `url:`, `body:`: count 65 to 336 ms warm, 0.8 to 2.1 s cold; `login` page 53 ms); `host:` borderline; met for the column filters |
| T5 load all, 250 ms warm, 1 s cold | **Missed** for `login` and `body:` (about 300 ms warm, 1.6 to 2.3 s cold, up to 3.4 s outlier) and for `header:`, `url:` cold (0.8 to 1.2 s); met for the rest |
| T6 `get` and body | **Met** (all under 1.3 ms) |
| T7 readers under load | **Met** except body search (p99 65 to 70 ms) |
| T8, T9 | Reported; no plan target |
| WAL bound (unstated, implied by plan 6.6 "WAL" and the disk budget) | **Missed**: unbounded under load |

## Findings and causes

### 1. The WAL never restarts under load (contradicts the design)

Facts: see "The WAL". Cause, narrowed by measurement here and proved by the
fix in bn-1rq (below):

- The writer's group commit opens `BEGIN IMMEDIATE` as soon as a record waits
  and keeps the transaction open for up to 50 ms (writer.rs, "Group commit").
  Under load the next `BEGIN` follows the previous `COMMIT` by microseconds.
- SQLite restarts the log (overwrites it from the start) only when a write
  transaction begins after a checkpoint has copied every frame. The checkpoint
  thread runs a passive pass every second; a pass never ends in the gap, and
  new commits land during it.
- Evidence: a second connection running `wal_checkpoint(PASSIVE)` every 25 ms
  reported `checkpointed == frames` every time, yet the frame count rose from
  134 to 142,133 and never restarted. A `wal_checkpoint(TRUNCATE)` from another
  connection while capture ran took 5.1 s and returned busy (it needs the write
  lock the writer never leaves); the same call when the writer was idle copied
  166 MB and emptied the WAL in 2.4 s. The same writer pattern with short
  transactions in plain SQLite (a Python loop, 100 inserts every 20 ms and a
  passive checkpoint every 25 ms) restarts the log constantly (1.5 MB WAL).
  Growth does not depend on the rate: 24 KB per flow at 200, 1,000, 2,500 and
  5,000 flows/s. It comes from the 14 indexes on `flows` plus the text-index
  tables: each commit rewrites about 500 pages (2 MB), so the WAL carries
  about 8 times the data that ends in the database (664 MB of WAL for a 78 MB database at 30,000 flows).
- Consequence: the disk budget (plan 6.6) counts the WAL, so a busy capture of
  about 40,000 flows spends a 1.3 GB WAL on a 300 MB database. Also, the WAL
  being 8 times the database makes a crash recovery replay long.

**Fixed in bn-1rq.** SQLite's rule, from its source (`walRestartLog`, called
before a transaction's first frame is written): the log is rewound only when
the writer's read snapshot took read mark 0, which it takes only if, when the
transaction began, every frame was already checkpointed; and only if no
reader holds marks 1 to N. sqlite.org/wal.html says the same in words ("the
writer checks how much progress the checkpointer has made, and if the entire
WAL has been transferred ... and no readers are making use of the WAL").
A checkpoint that finishes *during* a write transaction does not help that
transaction or, under load, the next one. Proved with a test before changing
the writer (`writer::tests::the_wal_stays_under_its_cap_under_sustained_capture_with_a_reader`:
4 senders, 1,200 flows, one reader looping, WAL size sampled after every
commit): the old writer 34.6 MB of WAL, never shrinking; a writer-thread
`wal_checkpoint(PASSIVE)` just before each `BEGIN` 2.6 MB (restarts, but
readers often leave it unfinished); `wal_checkpoint(RESTART)` there 1.5 to
1.8 MB.

What the writer does now (`crate::writer`, "Checkpoints"): before every batch
and every control call (an index batch, a collection), with no transaction
open, it looks at the `-wal` file; from 16 MiB (`writer.wal-checkpoint-kib`)
it runs `wal_checkpoint(RESTART)` on its own connection. No other connection
writes, so the only wait is for readers still on the WAL: none under 32 MiB
(a busy attempt costs nothing and is tried again before the next batch), at
most 100 ms from 32 MiB. `journal_size_limit` is 8 MiB, so the file shrinks
back after a restart. The passive thread stays: it bounds what a power loss
can take and does most of the copying ahead of the restart. Collecting the
batch before `BEGIN` (the other idea above) was not needed: the restart
depends on when the transaction begins relative to the checkpoint, not on how
long it stays open. The budget guard now also counts the WAL file's growth,
which the writer reports before each batch (`writer::tests::the_budget_guard_counts_wal_bytes`).

Cost: 12,089 against 14,156 flows/s through the writer alone (release, 20,000
flows, no reader, `writer::tests::throughput` with `WRITER_BENCH_WAL_KIB`),
WAL 8 MB against 361 MB. Numbers for the 100,000-flow run: "Before and after
bn-1rq" below.

### 2. The indexer costs the writer more than capture does

Measured in bn-1rq. The 2,000 flows/s were not the indexer thread's limit:
the writer's time for the FTS5 rows is. `index::tests::index_cost_by_batch_and_merge`
(release, unique 2 KiB flows, writer idle) splits a round into the writer's
time and the indexer thread's build time:

| Backlog | Batch | FTS5 merge | Writer, us a flow | Build, us a flow | Flows/s |
|---|---|---|---|---|---|
| 8,000 | 50 flows / 64 KiB | default (automerge 4, crisismerge 16) | 174 | 58 | 3,607 |
| 8,000 | 200 / 256 KiB | default | 163 | 35 | 4,461 |
| 8,000 | 500 / 1 MiB | default | 156 | 26 | 4,861 |
| 8,000 | 50 / 64 KiB | automerge 8 | 150 | 60 | 4,147 |
| 8,000 | 50 / 64 KiB | automerge 16, crisismerge 64 | 165 | 71 | 3,562 |
| 8,000 | 200 / 256 KiB | automerge 8 | 144 | 36 | 4,947 |
| 8,000 | 200 / 256 KiB | automerge 2 | 193 | 35 | 4,048 |
| 40,000 | 200 / 256 KiB | default | 220 | 79 | 2,371 |
| 40,000 | 200 / 256 KiB | automerge 8 | 196 | 78 | 2,720 |
| 40,000 | 200 / 256 KiB | automerge 16, crisismerge 64 | 201 | 91 | 2,508 |
| 40,000 | 200 / 256 KiB | automerge 2 | 285 | 81 | 2,343 |

In the 100,000-flow run the writer spent 27.7 s on index batches (277 us a
flow) and the indexer thread 6.8 s building them; capture costs the writer
about 90 to 100 us a flow. The cost grows with the index (FTS5 merges rewrite
segments; the longest batch is 100 to 260 ms when a merge lands in it), batch
size changes the build cost more than the writer's, and the merge settings
move the writer's cost by about 10 %, inside what one run to the next varies
by, so the defaults stay (changing them is a persistent FTS5 setting, a
migration-level choice). **So one writer that keeps the index current takes
at most about 1 / (100 + 277 us) = 2,650 flows a second on this corpus: T1
(5,000) and "the index keeps up" cannot both be met.**

**Design call (lead): capture comes first.** The index must never throttle
capture or the proxy. A query stays correct while the index is behind,
because flows above the watermark go through the residual scan
(`BACKLOG_SQL`, bounded by `ScanLimits` and reported to the user). So the
indexer now (`crate::index`, "Capture comes first"):

- under a writer saturated by capture, keeps to a fixed share of the
  writer's time, `saturated_share_percent`, **10 %** (was 2 %; configurable),
  in small batches (50 flows / 64 KiB), so no index batch holds capture
  records for long; the backlog is allowed to grow during a sustained burst
  and is visible (`IndexStatus::backlog_flows`, `proxy status`
  `pending.index_backlog`);
- when the writer is not saturated, takes what is free (25 % of an active
  writer, everything of an idle one), in batches of 200 flows / 256 KiB while
  the backlog holds 200 flows or more.

There is no lag bound any more (the `max_lag` control of an earlier version of
this fix was removed). Test, by counts and the pacing's own inequality, not
speed: `index::tests::the_index_keeps_to_its_share_of_a_saturated_writer_and_drains_when_idle`
(against a saturated writer the index's writer time is at most 10 % of the
span and batches stay small; against an idle writer the backlog drains fully,
nothing deferred, large batches).

**T3 restated:** after capture stops or drops below saturation, the backlog
drains at a stated rate; during a sustained burst it grows and is visible.
Measured drain rate (100,000-flow run, readers running): **1,440 flows/s**
(92,641 flows in 64.3 s); see "Before and after bn-1rq".

### 3. Text search decides every binary-body flow in memory (fixed: bn-qui)

`EXPLAIN QUERY PLAN` of a body search: `MULTI-INDEX OR` of the FTS match and a
materialised set `nc` of "flows the index does not cover", which is
`NOT_COVERED_SQL`: flows above the watermark, flows waiting, and flows linked to
a body in state `partial`, `cut` or `binary`. In this corpus 4,978 flows have a
binary body, and the "scanned" column is 4,978 for a needle that matches
nothing (4,993 for the 15-flow needle: 15 matches plus the 4,978). Each is read
back and decided by the evaluator (50 us), which is the whole 250 to 280 ms
warm. `login`, `header:` and `url:` pay the same through their rows (21,629
scanned for 16,651 matches; 8,735 for 3,845). The index itself answers in
under 1 ms.

**Fix (bn-qui, lead decision: text search does not look inside bodies that
sniff as binary).** The definition changed, in the evaluator and the store
together:

- `teapot_core::filter::eval::is_binary_body` is the one rule: the sniffer
  classes the decoded bytes as binary or an image, judged on the bytes alone.
  The evaluator's `inline_body_text` answers `BodyText::Binary` for such a
  body, and a bare word or `body:` term (plain or regex) never matches inside
  it. The indexer's `binary` state uses the same function, so "nothing in the
  index" is now the evaluator's answer too. Filter help and plan 6.4 say so.
- `NOT_COVERED_SQL` no longer lists `binary`; not-yet-indexed flows and
  `partial`/`cut` bodies stay in the residual scan. `url:`, `header:` and
  `has:cookie` use a new `BACKLOG_SQL` (watermark and `index_waiting` only),
  since `flow_text` is written with the watermark and never depends on a body.
- A bare word is sure for an indexed flow whose URL or headers hit, whatever
  its bodies.
- The `maybe` of every index-backed term is now one materialised set (hits
  `UNION ALL` not-covered), which SQLite reads in id order: the `MULTI-INDEX
  OR` and its `USE TEMP B-TREE FOR ORDER BY` are gone from text lists.
- A count builds the filter's sets once (sure and unsure counted in one
  statement over the candidates) instead of three times.

Scanned is now the number of matches (0 for the absent needle, 3,845 for
`header:authorization`, which the evaluator still decides because the index
does not keep the name/value split). Numbers in the table below.

### 4. `host:` list 100 sorts all matches (46 to 49 ms) (fixed: bn-qui)

Plan: `MULTI-INDEX OR` of four index ranges on `flows_host_rev`, then `USE TEMP
B-TREE FOR ORDER BY`, so all 30,000 or 60,000 matches are sorted to return 100.
`status:5xx` and `time:` plans have the same temp b-tree (7 ms; 5,000
matches). Cost grows with matches, so 1,000,000 flows would take 0.5 s.
A compound index does not help an `OR` of ranges.

**Fix (bn-qui), chosen by plan shape at run time.** Before a list ordered by
id, the reader runs `EXPLAIN QUERY PLAN` on its statement. Plans that read in
id order already (one index range, an index-backed set, the primary key) run
as they are. A plan that sorts (`host:`, `status:5xx`, `time:`, `path:`, an
`or` of such terms) first counts its candidates through the same covering
indexes, at most `W = sqrt(limit x newest id)` (3,162 here). Fewer than `W`:
sorting them is cheap and the planned statement runs. Otherwise the list walks
the primary key from the cursor through a window of `W` ids with `NOT INDEXED`
(`SEARCH flows USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)`, no temp
b-tree), stopping at the 100th match, and runs the planned statement beyond the
window only if the page is still short. `crates/teapot-store/src/query/tests.rs`
asserts these plans (`common_list_queries_read_rows_in_order_without_sorting_them`,
`ordered_and_sparse_list_queries_run_as_planned`); the differential tests page
through every example in both orders so the walk and its fallback are held to
the evaluator. The `PLAN` lines the benchmark prints are still those of the
planned statement, not of the walk the list runs instead.

Cost of the choice: when many candidates are all older than the window, the
walk reads `W` rows for nothing before the sort (not seen in this corpus).
A list of everything (`limit` 100,000) is one walk over the whole table:
`host:*.target.test` all warm 105 -> 110 ms, inside T5.

### Findings 3 and 4: before and after (bn-qui)

Same machine, same command (`STORE_BENCH_SEGMENT=1000
STORE_BENCH_BODY_PERCENT=25`), same corpus (4,978 binary bodies both times),
2026-11-19; load average 9 to 14 in both runs. Before is bn-2js's code
(commit 050f362), after is bn-qui. ms; warm is the median of 5.

| Filter | Matches | list 100 cold before / after | list 100 warm before / after | count cold before / after | count warm before / after | scanned before / after |
|---|---|---|---|---|---|---|
| `status:5xx` | 4,841 | 231 / 6.3 | 7.0 / 0.23 | 1.0 / 0.5 | 0.08 / 0.08 | 4,841 / 4,841 |
| `host:api.target.test` | 30,118 | 505 / 3.0 | 45 / 0.36 | 17 / 12 | 4.9 / 2.4 | 30,118 / 30,118 |
| `host:*.target.test` | 60,303 | 517 / 2.8 | 51 / 0.25 | 33 / 27 | 8.5 / 5.8 | 60,303 / 60,303 |
| `time:>1s` | 4,882 | 252 / 5.4 | 8.1 / 0.22 | 1.0 / 0.5 | 0.08 / 0.08 | 4,882 / 4,882 |
| `time:>1s time:<2s` | 3,880 | 207 / 6.7 | 6.4 / 0.30 | 0.9 / 0.5 | 0.12 / 0.11 | 3,880 / 3,880 |
| `path:/api/v1/items/42` | 39 | 4.0 / 3.7 | 0.08 / 0.16 | 0.2 / 0.2 | 0.03 / 0.01 | 39 / 39 |
| `header:authorization` | 3,845 | 468 / 27 | 29 / 4.9 | 1,003 / 481 | 93 / 32 | 8,735 / 3,845 |
| `url:items/42` | 398 | 445 / 18 | 28 / 1.6 | 776 / 74 | 65 / 4.2 | 5,376 / 398 |
| `login` | 16,651 | 636 / 135 | 51 / 23 | 1,896 / 494 | 334 / 33 | 21,629 / 16,651 |
| `body:"zxqv-canary"` | 15 | 1,592 / 96 | 256 / 12 | 1,654 / 98 | 286 / 12 | 4,993 / 15 |
| `body:"invalid credentials"` | 14,467 | 630 / 139 | 47 / 19 | 1,865 / 486 | 320 / 28 | 19,445 / 14,467 |
| `body:"add to basket"` | 5,236 | 573 / 147 | 44 / 18 | 1,855 / 350 | 317 / 21 | 10,214 / 5,236 |
| `body:"no-such-needle-anywhere"` | 0 | 1,626 / 91 | 254 / 11 | 1,627 / 89 | 252 / 12 | 4,978 / 0 |

Against bn-qui's targets: text-search list 100 warm 11 to 23 ms (under 50) and
cold 91 to 147 ms (under 500): **met**. `host:`, `status:` and `time:` list 100
warm 0.22 to 0.36 ms (under 15): **met**, and cold 2.8 to 6.7 ms. Counts for
text filters (reported, no bn-qui target): warm 4 to 33 ms, cold 74 to 494 ms,
so T4 (50 ms warm, 500 ms cold) is now met for every text filter, `login`,
`body:"invalid credentials"` and `header:authorization` cold within 4 %
of the limit. `header:` count still decides each of its 3,845 hits in memory
(the index has no name/value split). Every answer equalled the generator's.
Also changed, not in the table: loading every match (`all`) of a text filter,
warm 56 to 300 ms before and 4 to 43 ms after, cold 0.75 to 1.9 s before
and 69 to 499 ms after (T5 now met for all of them); `type:html` count, cold
495 -> 45 ms and warm 25 -> 11 ms (one pass over the candidates instead of
two); `host:` `all` warm 63 -> 65 and 105 -> 110 ms (the walk, above). The
other columns (other filters, `get`, body reads, capture) moved inside the
run-to-run spread. An earlier after run without the count change gave the
same list figures (text list 100 warm 13 to 22 ms, cold 108 to 166 ms).

### 5. Smaller points

- The header and URL index is 180 MB (1.8 KB a flow), 26 % of the database,
  and bounded by the number of flows, not body size.
- Cold `list 100` for `status:5xx` and `time:>1s` is about 200 ms against 0.9 ms
  for `status:404`: the temp b-tree reads 5,000 index entries scattered over the
  file, and reading the rows costs the rest.
- `projects verify` takes 7 s cold for 100,000 flows. It runs offline or on
  the engine's schedule; no target.

## Before and after bn-1rq

Same machine, program and corpus (`STORE_BENCH_BODY_PERCENT=25`), 2026-11-19,
load average 8 to 16 (other workers building). "Before" is this note's three
runs above. "After" is the unpaused run (`STORE_BENCH_SEGMENT` unset: 100,000
flows without a pause) with the final settings; one run each, so the spread is
not known. Tuning runs A to C used an earlier version of the fix with a lag
bound that slowed capture to keep the index current; the lead's design call
(finding 2) removed it. The
benchmark now also samples the `-wal` file after every commit and the index
backlog every 250 ms.

| | Before (segmented, 3 runs) | Before (stock, unpaused) | Tuning A | Tuning B | Tuning C | **After (final)** |
|---|---|---|---|---|---|---|
| Settings | | | restart at 32 MiB, wait 20 ms always, lag bound 5 s | 16 MiB, wait 20 ms always, lag bound 30 s | 16 MiB, no wait under 32 MiB, 100 ms from 32 MiB, lag bound 10 s | **as C, no lag bound: fixed 10 % share under saturation** |
| Flows | 100,000 with 99 pauses | stopped by the disk guard at 44,877 to 53,935 | 100,000 | 100,000 | 100,000 | **100,000** |
| WAL peak (after every commit / every 250 ms) | 259 to 392 MB (every 250 ms) | 1,349 to 1,409 MB, growing | 73 / 85 MB | 163 / 158 MB | 48 / 47 MB | **36 / 50 MB (cap 64 MiB)** |
| WAL restarts (busy, retried) | | 0 | 115 (176) | 93 (439) | 135 (549) | **95 (315)** |
| Capture rate (T1, 5,000) | 8,374 to 11,149 flows/s (pauses not counted) | 9,000 to 11,000/s started | 2,187/s | 2,450/s | 2,515/s | **6,480/s: met** |
| Send to commit p50 / p95 / p99 | 45-51 / 89-174 / 107-389 ms | | 914 / 1,726 / 2,164 ms | 681 / 1,945 / 2,306 ms | 834 / 1,551 / 1,761 ms | **260 / 444 / 969 ms** |
| Longest commit | 16 to 405 ms | | 303 ms | 454 ms | 17 ms | **17 ms** |
| Full-queue events | 0 | | 8,099 | 8,167 | 8,167 | **8,157** |
| Index backlog during capture, max | (drained every 1,000 flows) | 43,500 to 53,600 (334 to 449 indexed) | 28,388 | 85,618 | 40,076 | **94,806** |
| Backlog when capture ended | 1 % | | 17,404 | 81,442 | 27,825 | **92,641** |
| Drain after the last commit | 0.6 to 1.0 s | | 8.4 s | 49.7 s | 12.5 s | **64.3 s = 1,440 flows/s** |
| Index writer time / build time; longest index batch | | | 29.1 / 6.4 s | 31.6 / 9.2 s | 27.7 / 6.8 s | **34.9 / 15.3 s; 865 ms** |
| Body search p99 during capture (T7) | 65 to 70 ms | | 87 ms | 204 ms | 102 ms | **46 ms** |
| Project after shutdown; verify | 725 MB; clean | | 725 MB; clean | 725 MB; clean | 725 MB; clean | **726 MB; clean (also the backup)** |
| Peak disk, project plus backup | 1,450 MB | 1,504 to 1,565 MB (guard) | 1,450 MB | 1,449 MB | 1,450 MB | **1,451 MB** |

Reading it (final run; load average 6 to 10 at the time):

- **WAL: fixed.** It restarts all through the run and stayed at 36 MB (per
  commit; 50 MB sampled every 250 ms, which also sees index batches) against
  1.4 GB and growing; the cap is stated as 64 MiB (four times the threshold).
  Tuning run B shows why the wait had to change: the benchmark's reader holds
  a body search open 70 to 230 ms, so a 20 ms wait failed nearly every time
  and cost the writer 20 ms a batch for nothing; not waiting under twice the
  threshold and waiting up to 100 ms past it fixed both.
- **T1: met at a 10 % share**, 6,480 flows/s. The tuning runs A to C show what
  the removed lag bound cost: about 2,500 flows/s.
- **T2: p95 missed (444 ms), and the cause measured: it is queue time.** The
  benchmark's 8 senders run flat out, faster than the writer takes them
  (8,157 full-queue events), so a record waits behind a full queue: 10,000
  records at about 32,400 records/s (6,480 flows of 5) is 0.31 s, against a
  p50 of 260 ms. Commits themselves are short (p95 7.5 ms, longest 17 ms). The
  writer's capacity is below the old run's (no full-queue events there at
  8,400 to 11,100 flows/s) by the WAL restarts (15 %: `writer::tests::throughput`,
  12,089 against 14,156 flows/s) and the index share (10 %). No share value
  brings the p95 of a flat-out run near the window while the writer is the
  bottleneck; at an offered load below the writer's capacity (T1's 5,000
  flows/s) the queue stays short. A run paced at 5,000 flows/s
  (`STORE_BENCH_PACE=5000`) would measure that; it was not run (benchmark
  runs were limited). The p99 (969 ms) also contains one index batch of
  865 ms, an FTS5 merge landing in a 50-flow batch.
- **Index (T3 as restated): the backlog grew with the burst** (94,806 flows
  at most, 5 % indexed when capture ended) **and drained at 1,440 flows/s**
  (64.3 s), with the benchmark's reader running throughout. That rate is
  below the 4,500 to 5,000 flows/s of 200-flow batches on a fresh index
  (finding 2) because FTS5 merges grow with the index (build time also
  doubled, to 15.3 s).
- Readers during capture were faster than before (body search p99 46 ms),
  because the index is mostly behind and its pages move less.

## Small fixes made

None to the store. The benchmark's own stand-ins are listed under "Not done".

## Not done, proposed bones

1. **WAL restart under load** (finding 1): checkpoint after commit on the writer
   thread plus `journal_size_limit`, with a test that the WAL stays under a
   bound for 100,000 flows. Highest priority: it breaks the disk budget.
2. **Indexer throughput** (finding 2).
3. **Binary bodies force in-memory decisions in every text search** (finding 3).
4. **`host:` and range filters sort all matches** (finding 4).
5. **M2: a cheaper `flow_text` index** (finding 2, bn-1rq). The index costs
   the writer about 280 us a flow against about 100 us for capture, so it
   cannot keep up with a saturated capture and drains at about 1,440
   flows/s at 100,000 flows. Options: a lower FTS5 detail level
   (`detail=column` or `none`) for `flow_text` (180 MB, 26 % of the database;
   trigram phrase queries then need the in-memory check), fewer header bytes
   indexed (cookies, user agents), `automerge 8` (about 10 % less writer time,
   measured).

I did not create these bones (worker rules); the lead should.

## What is and is not proved

- Capture and read figures are measured on one machine that was shared with
  builds; the range over three runs is given. The answer of every
  filter equal the generator's (checked in the program).
- The WAL cause is established by the evidence above and by the plain-SQLite
  comparison; the proposed fix has not been tried.
- The segmented run is not a sustained-capture figure: a pause (47 to 60 s in
  total) lets the indexer and the checkpoint catch up every 1,000 flows. Its
  capture rate counts only sending plus the commit wait.
- Bodies are 25 % of their generated size and the vocabulary is synthetic, so
  the body index is smaller than a real corpus would give. The flow-count-bound
  figures (header index, `flows`, `messages`, WAL per flow) are not scaled.
- The cold figure depends on `fadvise` working on this filesystem (it does
  here: 128 MB read cold 12 times slower than warm). The disk's own cache is
  not dropped.

## Cheaper text index (bn-3m0n)

Follow-up to finding 2: the FTS5 rows cost the writer 277 us a flow at 100,000
flows, so the backlog drained at 1,440 flows/s. Options measured, on the same
machine as above (load average 3 to 7, other workers building; run to run the
rates differ by about 15 %, so read differences under that as noise).

**Method.** `index::tests::index_cost_by_batch_and_merge` (release, unique
2 KiB flows, idle writer; `INDEX_COST_FLOWS=40000 INDEX_COST_LARGE=1` for the
large index) and the store benchmark unpaused, with the knobs
`STORE_BENCH_FLOWS=40000 STORE_BENCH_BODY_PERCENT=1 STORE_BENCH_MAX_MB=300`.
The note's 100,000-flow runs need 700 MB and bn-3m0n may use 300 MB of disk,
so the corpus is the same but bodies are 1 % of their size (headers and URLs
are then the larger part of the index: 10.1 MB of `flow_text` against 6.9 MB
of `body_text` at 10,000 flows) and the comparison is at 40,000 flows, with
one run at 54,000 and one at 70,000 for the new settings. **No run at 100,000
flows was made**; the drain rate there is an extrapolation (below).

**Options.**

| Option | Result | Verdict |
|---|---|---|
| `detail = none` | FTS5 refuses a phrase and column filters (`fts5: phrase queries are not supported (detail!=full)`); `header:` and `url:` need columns | no |
| `detail = column` | no phrases either, but AND of terms and column filters work. A needle is looked up as the AND of its trigrams: a superset; exact only for a needle of 3 characters | **chosen** (below) |
| fewer header bytes | headers and URL are the larger half of the index (bodies are deduplicated by hash, headers are not). Not indexing some header text makes the index miss flows for bare words and `header:`, so every text query would need a scan of all flows. Skipping lines is only safe with a second structure (distinct header lines indexed once, linked to flows, as bodies are): follow-up bone | not done |
| merge settings | `automerge 8` takes 142 against 176 us a flow (writer, 40,000 flows, 200-flow batches); `automerge 16 crisismerge 64` the same (141); `automerge 12 crisismerge 24` 148; `automerge 0` 129 (but up to 15 segments a level for every query); `automerge 2` 188 | **automerge 8** |
| batch size | 500 flows / 1 MiB: build 33 to 39 us a flow against 66 to 75 for 200 / 256 KiB, writer 130 against 142 (with automerge 8); longest batch 116 to 178 ms against 40 to 55 ms | **500 / 1 MiB for a backlog when the writer is not saturated**; under saturation batches stay at 50 / 64 KiB and the share is unchanged |
| second writer connection | measured in M1 (`index` module docs): halves capture; not retried | no |

**Cost test, 40,000 flows, writer us a flow / build us a flow / flows per second.**

| Settings | Writer | Build | Flows/s |
|---|---|---|---|
| before: positions, automerge 4, 200 / 256 KiB (bn-1rq run) | 220 | 79 | 2,371 |
| `detail = column`, automerge 4, 200 / 256 KiB | 176 | 75 | 3,749 |
| `detail = column`, automerge 8, 200 / 256 KiB | 142 | 70 | 4,460 |
| `detail = column`, automerge 8, 500 / 1 MiB (**chosen**) | 130 | 33 | 5,831 |

**Store benchmark, unpaused, backlog drained after the last commit.**

| | Flows | Backlog | Drain | Flows/s | Writer time on index | `project.db` |
|---|---|---|---|---|---|---|
| before (3 runs) | 40,000 | 34,194 / 34,890 / 33,262 | 10.9 / 10.6 / 9.9 s | 3,130 / 3,290 / 3,350 | 8.9 / 8.6 / 8.0 s (about 215 us a flow) | 201 to 204 MB |
| positions kept, automerge 8, 500 / 1 MiB (control) | 40,000 | 36,680 | 7.96 s | 4,610 | 7.0 s | 199 MB |
| **chosen** (2 runs) | 40,000 | 37,534 / 34,083 | 6.74 / 6.78 s | 5,570 / 5,030 | 6.0 / 6.0 s (150 us) | 148 MB |
| **chosen** | 54,000 | 49,902 | 11.24 s | 4,440 | 9.7 s (179 us) | 199 MB |
| **chosen** | 70,000 | 64,625 | 13.04 s | 4,960 | 11.4 s (162 us) | 261 MB |

The 54,000 and 70,000 runs are above 4,000 flows/s and show no clear decline
with index size between 40,000 and 70,000 flows (the spread is about 15 %), but
the earlier runs found the cost per flow growing with the index, so **at
100,000 flows about 4,000 to 4,500 flows/s is expected: the criterion (4,000)
is probably met, with little margin, and was not measured at that size**. The control row shows what the merge and batch
changes give alone (about 4,600 at 40,000 flows, so probably under 4,000 at
100,000); `detail = column` is what makes the margin, and takes the database
27 % smaller (204 to 148 MB; the text index was 60 % of the database).

**What it costs: text queries.** With positions gone, a hit for a needle of
more than 3 characters is only a candidate (all its trigrams are in the text,
perhaps apart), so the query compiler no longer treats the index as sure for
it and the evaluator checks each candidate. Results are the same
(`query::tests::every_example_returns_the_evaluators_set`, the random-filter
test and `index::tests` differential tests, with needles whose trigrams lie
apart added). Time, 40,000 flows, warm (cold) `count`:

| Filter (matches) | Before | After |
|---|---|---|
| `login` (6,702) | 11.6 ms (206 ms) | 62.5 ms (473 ms) |
| `body:"invalid credentials"` (5,812) | 9.7 ms (204 ms) | 122 ms (595 ms) |
| `body:"add to basket"` (2,099) | 7.5 ms (139 ms) | 39 ms (357 ms) |
| `body:"zxqv-canary"` (9) | 4.3 ms | 8.5 ms |
| `body:"no-such-needle-anywhere"` (0) | 3.9 ms | 4.3 ms |
| `url:items/42`, `header:authorization` | unchanged (these were supersets already) | |

Cost is about 10 us per candidate flow, so a count of a common word over
100,000 flows is 100 to 300 ms warm. Rare needles and misses are as before.
`list 100` of a text filter is unchanged (the page stops after 100 rows).
The plan's T4 (50 ms warm for a text count) was already missed (65 to 336 ms);
it is now missed by more for common words. If that matters, the way back is
`detail = full` for `body_text` only with the other changes kept (the control
row), or indexing header lines once (the follow-up above).

**Migration.** Schema version 2 (`sql/v2_fts_detail.sql`) drops and recreates
`flow_text` and `body_text` (a contentless table cannot change its detail
level, and its text is not stored), clears `body_index`, `body_links` and
`index_waiting` and sets the watermark to 0, so the indexer re-indexes the
whole project after the upgrade. Until it has, queries evaluate the flows
above the watermark in memory, so answers are right, only slower (for
100,000 flows the re-index takes about 20 s at the drain rate above).
`schema::tests::version_two_rebuilds_the_text_index_and_keeps_the_data`
migrates a version 1 project with index rows and checks the data stays, the
index starts again, the tables refuse phrases and answer trigram ANDs, the
merge setting is stored and the forget triggers work.

## Shared header index and pipelined build (bn-208i)

The URL index keeps one URL per flow. The header dictionary keeps one row
per distinct ASCII-folded name and value, with one link per flow and line.
The link records the request side, the response side, or both. SQLite uses
the covering link index for side-specific queries. Bare terms narrow with
FTS5 and confirm the byte substring once per distinct line before following
its links. Named header queries use the dictionary's name key and match the
value as bytes. Exact header hits skip the residual evaluator. URL and body
candidates for longer bare needles can still need residual evaluation.
The body state index lets continuation and coverage checks seek to partial
or cut bodies. [SQLite FTS5](https://www.sqlite.org/fts5.html)
[SQLite query planner](https://sqlite.org/queryplanner.html)

With an idle capture writer the indexer keeps at most one batch with the
writer and prepares one successor. It uses the predicted watermark and body
keys only if the writer acknowledges the predecessor's commit. Waiting and
partial-body batches settle first. If capture saturates the writer, an
enlarged batch is discarded after pacing or at writer dispatch if capture
arrived while it was queued. The writer refuses it before opening a
transaction. The next build uses the small limits even if capture has already
drained, then normal backlog batching can resume. A capture record that
arrives after dispatch can still wait for the in-flight transaction.
An apply failure rolls back links, text and the watermark together and
discards the successor. The next build reads the committed state. Body links
resolve by hash and coding inside the write transaction, so a reused
SQLite rowid cannot bind a flow to an unrelated body.

The default batch budgets are 50 flows and 64 KiB of text under capture
pressure, or 500 flows and 1 MiB of text when draining a backlog. Repeated
header lines still count toward each batch's text budget. Each raw-head read
stops at that budget plus at most one flow's heads and target. A batch can
cross the text limit by one flow's heads, URL and one additional chunk per
body. Body decoding keeps the existing per-body cap. The persistent
dictionary grows with distinct lines and links. Deleting a flow removes
its links, and the last link removes the line and its FTS entry.

Version 10 migrates under the engine lock in one transaction. It rebuilds
URL and header coverage from captured messages, clears the waiting set and
resets the shared watermark. It retains the bodies, existing body IDs,
chunks, and links. Until the rebuild catches up, query scan limits apply
to the backlog and the evaluator checks it. A migration failure leaves the
original v9 schema and watermark intact. The migration is forward-only.
Restoring a pre-upgrade backup is required to return to a v9 binary.

The differential tests compare indexed queries with the evaluator for
duplicate headers, request and response sides, malformed UTF-8, embedded
NUL and negation. The controlled writer test holds the first acknowledgement
while the next build starts, aborts the first write after the derived rows
are inserted, and checks that the retry applies every flow in order.
The populated v9 fixture exercises migration failure, retry and clean-create
schema parity. An oversize-head test confirms every flow advances and repeated
lines still share one dictionary row.

The scripted-load regression runs through the real writer and saturates
capture after the indexer has selected a prepared successor. It tests both
batch limits and the allowed single-flow text overrun. A second test queues
capture while an enlarged index batch is waiting for dispatch. It observes
one constrained rebuild from the original watermark and verifies the final
index covers all captured flows.

### Matched 100,000-flow benchmark

On 2026-11-24, the same `store_100k` harness ran schema v9 at `b68aadc7`
and v10 with the dispatch guard in sequence, using independent release
build directories. Each run used 100,000 flows and the full body sizes
(281 MB sent), eight unpaced capture threads, the default writer and
indexer, one continuous reader, and a 2,500 MB scratch limit on NVMe. The
host was a Threadripper 9970X with rustc 1.100.0 and bundled SQLite 3.54.1.
Other work was running on the host. The one-minute load average at start
was 18.94 for v9 and 7.81 for v10. CPU pressure `some` over the preceding
60 seconds was 3.43% and 0.45%, respectively. This single pair measures the
combined changes under that load.

| Measurement | v9 | v10 |
|---|---:|---:|
| Capture to last commit | 19.36 s | 15.42 s |
| Flows left to index after the last commit | 94,351 | 94,096 |
| Drain after the last commit | 32.41 s | 28.78 s |
| Drain throughput | 2,911 flows/s | 3,269 flows/s |
| Capture start to searchable | 51.78 s | 44.20 s |
| Index writer time / build time | 27.12 / 5.88 s | 22.39 / 8.20 s |
| Longest index apply | 316.9 ms | 397.6 ms |
| URL and header index pages | 103.1 MB | 43.9 MB |
| Body text index pages | 184.5 MB | 184.4 MB |
| `project.db` after shutdown | 705.4 MB | 648.5 MB |
| Indexed flows / index errors | 100,000 / 0 | 100,000 / 0 |

The URL and header index used 57% fewer bytes, and the database shrank 8%.
The v10 drain took 3.63 s less in this pair and remained above the 10 s
backlog-drain target. The full-body rate also remained below the earlier
4,000 flows/s goal.

Query times below are counts on the drained store. A residual check reads
the flow and calls the in-memory evaluator. Both runs returned the same
counts for all 21 benchmark filters. The project and its backup passed
verification in both runs.

| Filter | Matches | Cold count, v9 → v10 | Warm count, v9 → v10 | Residual checks, v9 → v10 |
|---|---:|---:|---:|---:|
| `header:authorization` | 3,845 | 468.65 → 142.04 ms | 31.09 → 6.74 ms | 3,845 → 0 |
| `res.header:content-type` | 100,000 | 1,629.67 → 388.17 ms | 563.33 → 70.48 ms | 100,000 → 0 |
| `content-type` | 100,000 | 1,684.57 → 421.65 ms | 563.38 → 84.38 ms | 100,000 → 0 |
| `login` | 16,651 | 1,368.94 → 1,006.71 ms | 150.57 → 133.52 ms | 16,651 → 16,651 |

The common header counts still exceeded 50 ms warm. Warm `list 100` for
`res.header:content-type` went from 36.60 to 35.20 ms, and `content-type`
went from 42.79 to 47.89 ms. The mixed URL, header and body term `login`
still sent its candidates to the evaluator in both runs.
