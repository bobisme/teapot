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

Facts: see "The WAL". Cause, narrowed by measurement, not proved by a fix:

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

Proposed fix, for a follow-up (needs the writer restructured, so not done
here): run a passive checkpoint on the writer thread right after a `COMMIT`
when the WAL is over a limit (say 32 MB), where no transaction is open and the
next `BEGIN` restarts the log; and set `journal_size_limit` so the file shrinks.
A cheaper test of the idea is to make the writer begin its transaction after it
has collected the batch.

### 2. The indexer is 2.4 times slower than the capture target

2,000 flows/s with the writer idle. Per batch (50 flows) the indexer writes
about 0.3 MB of FTS pages. The throttle (2 % of the writer's time while capture
is saturated) is deliberate, so a burst makes the backlog grow to nearly the
whole burst (334 of 44,000 flows in the stock run). The plan says a new flow
"may take a moment"; at 5,000 flows/s for a minute the body index would be 3 to
5 minutes behind. Not profiled: the cost per flow (0.5 ms) is what the
`index::tests::throughput` bench also reports (about 0.2 ms per flow row).
Proposed follow-up: profile the indexer (batch size, `flow_text` cost of 1.8 KB
a flow) and decide whether `body:` should say "index N flows behind" in its
answer (the status line shows `backlog_flows` already).

### 3. Text search decides every binary-body flow in memory

`EXPLAIN QUERY PLAN` of a body search: `MULTI-INDEX OR` of the FTS match and a
materialised set `nc` of "flows the index does not cover", which is
`NOT_COVERED_SQL`: flows above the watermark, flows waiting, and flows linked to
a body in state `partial`, `cut` or `binary`. In this corpus 4,978 flows have a
binary body, and the "scanned" column is 4,978 for a needle that matches
nothing (4,993 for the 15-flow needle: 15 matches plus the 4,978). Each is read
back and decided by the evaluator (50 us), which is the whole 250 to 280 ms
warm. `login`, `header:` and `url:` pay the same through their rows (21,629
scanned for 16,651 matches; 8,735 for 3,845). The index itself answers in
under 1 ms. Fix options (a design call, so a bone): treat binary as covered
when the evaluator can never match a text needle in it, or store the binary
flag on `flows` so the evaluator skips the body read, or cache the verdict per
body hash like the index does for text.

### 4. `host:` list 100 sorts all matches (46 to 49 ms)

Plan: `MULTI-INDEX OR` of four index ranges on `flows_host_rev`, then `USE TEMP
B-TREE FOR ORDER BY`, so all 30,000 or 60,000 matches are sorted to return 100.
`status:5xx` and `time:` plans have the same temp b-tree (7 ms; 5,000
matches). Cost grows with matches, so 1,000,000 flows would take 0.5 s.
Not fixed: a compound index does not help an `OR` of ranges. Proposed
follow-up: compile `host:` to one range (the exact name and its subdomains are
two ranges only because of how the key is built) or order by `id` through the
primary key and test the host column (this is the `sure`/`maybe` split's job).

### 5. Smaller points

- The header and URL index is 180 MB (1.8 KB a flow), 26 % of the database,
  and bounded by the number of flows, not body size.
- Cold `list 100` for `status:5xx` and `time:>1s` is about 200 ms against 0.9 ms
  for `status:404`: the temp b-tree reads 5,000 index entries scattered over the
  file, and reading the rows costs the rest.
- `projects verify` takes 7 s cold for 100,000 flows. It runs offline or on
  the engine's schedule; no target.

## Small fixes made

None to the store. The benchmark's own stand-ins are listed under "Not done".

## Not done, proposed bones

1. **WAL restart under load** (finding 1): checkpoint after commit on the writer
   thread plus `journal_size_limit`, with a test that the WAL stays under a
   bound for 100,000 flows. Highest priority: it breaks the disk budget.
2. **Indexer throughput** (finding 2).
3. **Binary bodies force in-memory decisions in every text search** (finding 3).
4. **`host:` and range filters sort all matches** (finding 4).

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
