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
