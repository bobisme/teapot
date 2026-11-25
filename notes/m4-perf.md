# M4 performance notes

Owner: bn-2476 (M4). Two fast paths in front of the Lua stage and the
scope gate, and four measurements of the discovery queries. The M4 exit
bone links this file; the lead re-runs the benchmark on a quiet machine
with the commands below.

## A. The Lua stage and the edit path

### A1. Hook filters answered from the request head

Before: with any request hook loaded, every request built a full flow
snapshot (a clone of the request, the connection facts, the tags, the noise
class, the scope decision) to evaluate the filters, and the request body was
buffered for the Lua stage (`wants_request_body` was "some request hook
exists"), even when no filter could match.

Now: `Matcher::on_request_head` (`teapot-core/src/filter/eval.rs`) answers a
filter from the request in hand in three values. The head terms are `url`,
`scheme`, `host`, `path`, `type`, `method`, `port` and `header` (with no
response yet, `type` and `res.header` are false); every other term
(`in:scope`, `noise:`/`is:noise`, `tag:`, `session:`, `state:`, `is:*`,
`has:*`, `size:`, `time:`, `status:`, body terms, bare words, `shape:`) is
unknown. `HookTable::may_match_request_head` (`teapot-lua/src/api/on.rs`)
is false only when every hook of the event has a filter the head decides
false. Then the Lua stage (`teapot-engine/src/lua/stage.rs`) builds no
snapshot in `request_headers` / `request_body` / `request_streamed`, and
`Stage::wants_request_body_for` (new, `pipeline/stage.rs`; the driver asks
it on the working request once every headers stage ran) is false, so the
body streams. Response hooks are not checked early.

Why a "no" from the head cannot differ from the full evaluation:

- The head terms are one code path (`eval_head` over a `Head`) used by both
  the full match and the head answer, on the same values: the snapshot's
  request and destination are clones of the very `edit.request()` and
  `edit.destination()` the check read, and a request snapshot has no
  response.
- The tree is evaluated in Kleene logic: `and` is false only when an
  operand is definitely false, `or` only when all are, `not` keeps unknown.
  A definite answer therefore holds for every value the unknown terms can
  take, so the two-valued evaluation reaches it too.
- The buffering decision is asked on the head after every headers stage;
  the only body stage before Lua that could change the head is a rule's
  `replace`, and that stage then wants the body itself, so the body is
  buffered anyway and the Lua body phase re-checks on the head it gets.
- Anything not certain (a hook with no filter, an unknown term, a response
  event) takes the old path unchanged.

One visible difference: a flow whose only body consumer was a set of Lua
hooks that cannot match is no longer tagged `body-stages-skipped` when its
body is streamed for another reason (over the buffer limit, `Expect:
100-continue`): no stage that wanted it was skipped. `script-skipped` is
unchanged (it already needed a matching hook).

Tests: `the_head_answer_is_the_full_answer` (core proptest, 2,048 cases:
generated filters of head and non-head terms, generated heads, four random
rests of the flow and context each; a definite answer equals the full
answer); `the_head_says_no_only_when_no_hook_matches` (teapot-lua proptest,
256 generated hook sets and snapshots); `the_head_check_changes_no_hook_run_and_no_wire_byte`
(lab proptest, 12 generated hook sets, filters, events, edits and requests
through a whole engine with and without the check: the same client reply,
origin bytes, flow tags and provenance; never more snapshots or buffered
bodies); `five_unmatched_hooks_build_no_snapshot_and_buffer_no_body`. A
deliberately wrong "no" (say "no" for every POST) fails the lab proptest,
and a head answer that treats unknown terms as false fails the core one.

### A2. No IDNA work for an unchanged host

Before: every request-side edit re-read the destination with
`Destination::edited`, whose rule 1 (`retargeted`) canonicalised the
authority of both the old and the new request target whenever the target
is absolute-form (every plain-HTTP proxied request). It runs on the hook
thread after each request edit (`teapot-lua/src/flow/edit.rs`,
`refresh_destination`) and in the engine when the change is put in place
(`lua/change.rs`, `put_request`; the intercept resume too).

Now (`teapot-core/src/flow/connection.rs`): when the old and the new target
carry the same scheme and authority bytes, `retargeted` answers "no move"
without reading them. `of_absolute_target` reads nothing but those bytes
(the split is the same function), so the two readings would be equal, and
equal readings never move the request. Any byte difference, letter case
included, takes the full path. The `Host` rule already compared bytes before
canonicalising. No cache. The gate is not changed: it judges the final
request exactly as before, on the same request and the same destination.

Tests: `an_edit_that_leaves_the_host_unchanged_does_no_idna_work` (path
only, a header only, unchanged trailing dot, upper case, percent-encoding
and IDN: 0 UTS 46 passes and the old destination; host case, IDN, port,
`Host` changes: the old destination); `the_edited_destination_is_the_reference_one`
(proptest, 4,096 pairs of targets and `Host` headers against the old code);
`edits_go_where_they_went_and_the_gate_decides_as_it_did` (engine: the same
destination and the same `dry_check` verdict as the old code for each named
edit; 3 or more of them refused, so it is not vacuous).

### Counts (deterministic; the acceptance)

| | before | after |
|---|---|---|
| five unmatched request hooks (`host:nope.test`), a POST: snapshots built | 1 per flow | 0 |
| the same: request bodies buffered for Lua | 1 | 0 |
| an edit that leaves the host unchanged (`edits-header`): UTS 46 passes in `Destination::edited` | 4 per request (2 on the hook thread, 2 in the engine; 8 for a host name) | 0 |
| the gate's own share on that request (unchanged, for comparison) | 7 per gate call, 2 calls (relayed: 2 per call) | same |

The gate's share (`the_gate_share_of_idna_work_on_the_bench_request`): an
originated request runs `extract_names` three times per gate call
(`permit_for`, the spelling rule, `Scope::check`) plus the destination.
That is the remaining IDNA work on the edit path; filed as **bn-3dh0** (M5:
extract once, pass the extraction on; a pure refactor with a differential
test).

### Timings (loaded machine: not conclusive)

`just lua-bench`'s proxied scenario, before (main at `7975813a`) and after
(this bone), release lab binaries, run **interleaved A, B, A, B, 6 pairs**,
each run one round of `no-script`, `five-unmatched`, `edits-header`, 4 s
per `oha` run (50 connections, then 1). 1-minute load average 15 to 63
during the runs (other workers building); 2026-11-21, 21:10 to 21:20.

| scenario | before req/s median [min..max] | after req/s median [min..max] | before CPU us/req median | after CPU us/req median |
|---|---|---|---|---|
| no-script | 9,188 [7,605..9,859] | 8,066 [2,410..9,873] | 190.9 | 175.8 |
| five-unmatched | 7,934 [7,292..9,683] | 8,824 [228..9,988] | 193.6 | 194.0 |
| edits-header | 6,333 [4,640..8,885] | 6,862 [3,714..9,089] | 235.8 | 241.2 |

Within-run differences (the same engine binary, minutes apart), median of
the 6 runs: five-unmatched against no-script, req/s -7.6 % before and
+2.7 % after; CPU per request -7 us before and +17 us after. The two signs
disagree with each other and the spread between runs of one scenario is 30
to 300 %, so time cannot resolve a change of this size here (as in bn-26qc's
runs). The counts above are the result; a quiet-machine run should show
five-unmatched at no-script.

To repeat from the repository root with `oha` on PATH, build each revision
with its target for `lua_bench`. Use `lab` on revisions before bn-9ipr and
`lab_scripts` on revisions with the split.

```sh
mkdir -p target/scratch/m4-perf/bin
# Build on each revision with the corresponding side and target.
side=after # use before for the baseline revision
bench_target=lab
if test -f crates/teapot-engine/tests/lab_scripts.rs; then
  bench_target=lab_scripts
fi
cargo test -p teapot-engine --release --locked --test "$bench_target" --no-run
cp path/to/executable-printed-by-cargo "target/scratch/m4-perf/bin/lab-$side"
# Keep both copies in the same bin directory.

# 6 interleaved pairs; logs in target/scratch/m4-perf/ab/
env -u NO_COLOR notes/m4-perf/ab.sh 6
# or the whole benchmark on one build
just lua-bench
```

The A/B script checks that both executables contain exactly the ignored
`lua_bench::proxied_requests` test. Every run must print a measurement row.
[`ab.sh`](m4-perf/ab.sh)

`LUA_BENCH_ONLY` takes a comma-separated list (bn-2476). The counts:
`cargo test -p teapot-core --lib flow::connection filter::eval`,
`cargo test -p teapot-lua --lib api::on`,
`cargo test -p teapot-engine --test lab_scripts lua_stage::`.

## B. Discovery queries

Measured 2026-11-21 on a release `teapot` (this workspace), the machine
loaded the whole time (1-minute load average 18 to 50). Wall time with
process start, offline (none of the four needs an engine). Peak RSS from
`/usr/bin/time -v`. Several runs each; "cold" is the first run after the
data was written.

Data: **1,000,000 flows** from the `store_100k` bench corpus (capture
263.9 s, 3,789 flows/s), folded into the site map by a real engine (about
64 s: 56,897 nodes, 207,815 params), then by SQL **100,000 nodes on one
host (`big.test`) and 1,000,000 params over them**: 156,897 nodes and
1,207,815 params in all.

| query | time | rows | peak RSS | interactive? |
|---|---|---|---|---|
| `flows list shape:<busy key>` (150,039 flows) | 0.01-0.02 s | 50 (a page) | 27 MB | yes |
| `flows list shape:<busy key> --count` | 0.74-0.86 s (4.84 s cold) | stops at the 10,000-flow check limit | 28 MB | borderline, incomplete |
| `flows list shape:<quiet key>` (159 flows) | 0.26-0.45 s, median 0.32 | 50 | 28 MB | yes |
| `flows list shape:<quiet key> --count` | 1.27 / 1.77 / 2.19 s | 159 | 28 MB | **no** |
| `sitemap show big.test` (100,000 nodes) | 0.21-0.23 s (1.09 s cold) | 50 | 28-32 MB | yes |
| `sitemap show big.test --limit 10000 [--all]` | 0.32-0.33 s | 10,000 | 105 MB | yes |
| `sitemap show www.shop.test --filter status:500` (2,000-check bound) | 124.7 s | 0 (bound hit) | 31 MB | **no** |
| `sitemap show big.test --filter method:GET` | killed at 900 s (about 19 min projected) | - | 26 MB | **no** |
| `params list` (1,207,815 params, 15,016 groups) | 1.98-2.15 s, median 2.05 (3.33 s cold) | 50 | 27-31 MB | **no** (about 2x the mark) |
| `params list --limit 500` / `--host big.test` / `--offset 2900` | 2.08-2.41 s | | | no |
| `params list --name p12 --location query` | 0.98-1.27 s | | | borderline |

Memory is bounded in every case: it follows `--limit` (at most 10,000), not
the number of flows, nodes or params.

Query plans (`EXPLAIN QUERY PLAN`):

- `shape:<key>`: `SCAN flows` with a correlated subquery into
  `sitemap_nodes` per row: the shape condition cannot use an index, so each
  SQL pass reads all 1M flows (0.9 s CPU for the quiet key's count).
- `sitemap show` tree order: `SEARCH sitemap_nodes USING INDEX` on the
  host, then `USE TEMP B-TREE FOR ORDER BY`: 0.09 s for 100,000 rows. The
  host list is 0.09 s too.
- `sitemap show --filter`: one full one-row `flows list` per node check,
  with the same unindexed shape condition: `status:500` reads 47,714 rows a
  check (40-70 ms), `method:GET` 693,602 (0.57 s). Narrowed through the
  host index on the same database: 0.5 ms (`big.test` GET), 6 ms
  (`docs.example.test` GET), 72 ms cold (`www.shop.test` 500). The database
  has no `sqlite_stat1`, so without a hint the planner takes the method
  index.
- `params list`: walks `params_name` with a table lookup per row, joins
  `sitemap_nodes` even with no `--host`, two `USE TEMP B-TREE` sorts. On a
  copy: no join and a full scan 0.62 s; a covering index `params (location,
  name, count)` and no join without `--host` 0.08 s (0.26 s with the join).

Filed, no migration or index added here:

- **bn-2epn** (M4, under bn-2ci): `flows list shape:` and `sitemap show
  --filter` narrow the shape condition through the host index. M4 because
  `--filter` is an M4 command unusable at its own bound, and the fix needs
  no migration (look the node's scheme, host, port, method up once and
  emit equalities the `flows_host` index serves; the indexed `shape_key`
  column is the later step).
- **bn-22fg** (M5, under bn-142): `params list` covering index and no join
  without `--host`.

To repeat, from the repository root. The scripts are in
[`m4-perf/`](m4-perf/): `gen_nodes.sql`, `t.sh` (N timed runs; env `S`,
`TEAPOT`, `RUNTIME_DIR`: the control socket path is at most 107 bytes, so
the runtime dir must be short), the plan queries `shape_q.sql`, `sm_q.sql`,
`pq.sql`, and `exp.sql` (the `params` fix test). Data goes under
`target/scratch/m4-perf/` (on disk; about 2.4 GB):

```sh
S=target/scratch/m4-perf; P=$S/p1m; DB=$P/.teapot/project.db
cargo build --release --locked -p teapot              # target/release/teapot
# 1. 1M flows: about 4.5 min of capture (263.9 s here), about 8 min with the build
#    (the project lands in target/store-100k-bench/.tmp*/project; stop the bench after "all committed")
STORE_BENCH_FLOWS=1000000 STORE_BENCH_BODY_PERCENT=1 STORE_BENCH_KEEP=1 STORE_BENCH_INDEXER=0 \
  STORE_BENCH_MAX_MB=12000 cargo bench --locked -p teapot-store --bench store_100k
mkdir -p $S && mv target/store-100k-bench/.tmp*/project $P
# 2. fold the site map (about 64 s): an engine until sitemap_state.watermark = 1000000, then stop it
#    (same XDG_* and short XDG_RUNTIME_DIR as t.sh sets)
target/release/teapot --project $P proxy start --detach --listen 127.0.0.1:0 --no-enforce
sqlite3 -readonly $DB 'select watermark from sitemap_state'
target/release/teapot --project $P proxy stop
# 3. 100,000 nodes on big.test and 1,000,000 params (4 s)
sqlite3 $DB < notes/m4-perf/gen_nodes.sql
# 4. the measurements
notes/m4-perf/t.sh 5 --project $P flows list shape:s1-fa300eef0f854fe078e63679f98996c5 --count   # busy key
notes/m4-perf/t.sh 5 --project $P flows list shape:s1-f27e3a0fbd224e285e46e0b9157c4077 --count   # quiet key
notes/m4-perf/t.sh 5 --project $P sitemap show big.test --limit 10000
notes/m4-perf/t.sh 1 --project $P sitemap show www.shop.test --filter status:500
notes/m4-perf/t.sh 5 --project $P params list
# 5. plans and the params fix test (exp.sql attaches p1m/.teapot/project.db relative to $S)
for q in shape_q sm_q pq; do sqlite3 -readonly $DB < notes/m4-perf/$q.sql; done
(cd $S && sqlite3 exp.db < ../../../notes/m4-perf/exp.sql)
```

The shape keys are those of this deterministic corpus (the same seed gives
the same keys).

## After bn-2epn

What changed (`crates/teapot-store/src/filter_sql.rs`, "Shapes through
the host index"). The reader looks the key's node up first, in the
query's own transaction. `shape:<key>` then becomes one set read through
`flows_host` (`INDEXED BY`): the hosts from `h` to `h || '/'`, then the
per-row test as before. The odd rows the old condition always kept (an
oversized or non-ASCII host or method, or a host with no method) are added
to the set. No index finds them, so they are read once from the two
covering indexes and bound as ids. A `FlowReader` keeps them while
`PRAGMA data_version` and its own change count stay the same, so the 2,000
checks of one `sitemap show --filter` read them once. Past 1,000 odd rows,
each statement reads them itself.

There is no migration, no index and no dependency. The rows are the same
as before:

- `query::tests::shape::shape_sets_equal_the_per_row_condition` and
  `every_host_against_every_node_host` compare the new sets with the old
  per-row condition, which the test keeps word for word. They cover 300
  generated projects plus every host against every node host: mixed case,
  one to three trailing dots, IDN as Unicode and as `xn--`, full-width,
  controls, 255 and 256 characters, non-default ports, odd and missing
  methods, and rows with no destination. Each project is checked with the
  odd rows bound and with them read per statement, alone and inside
  `not`, `method:GET ...` and `status:500 or ...`.
- `shape_queries_answer_as_before` compares the reader with a reader that
  has no lookup. It covers lists, counts (matched, at most, complete,
  examined) and the `sitemap show --filter` check (a page of one: ids,
  stop and examined).
- `shape_terms_read_flows_through_the_host_index` checks the plans of the
  list and count statements the reader really emits. The plans must
  contain `SEARCH flows USING INDEX flows_host (host>? AND host<?)`, and
  the top-level read of `flows` must take ids from the set (`rowid=?`).
  This also holds next to `method:`, `status:` and `time:`, whose indexes
  the planner would otherwise take. The reference form must not show
  `flows_host`. With the `INDEXED BY` removed, the test fails: the set
  goes through `flows_method`.

Found on the way and filed as **bn-iq7y** (M4, bug, under bn-2ci; both
forms have it): the narrowing misses a flow whose stored host is not in
canonical form, such as `Example.COM..` or odd IP forms. The key keeps
what `core::names` gives for such a host, which is not the stored host
lower-cased. The proxy stores canonical hosts, so only imported, edited or
hostile rows are affected. The reader test allows only that class of miss.

Same 1M project, release build, machine loaded (load average 25 to 72),
wall time including process start:

| query | before | after bn-2epn |
|---|---|---|
| `sitemap show big.test --filter method:GET` (2,000 checks) | killed at 900 s | 0.46-0.66 s (1.91 s at load 27): 2,000 checks, cut at the check bound |
| `sitemap show www.shop.test --filter status:500` | 124.7 s, 2,000 checks | 142.9 s with no time bound; 5.06-5.07 s (7.58 s cold) with it: 84 checks, cut at the time bound |
| `flows list shape:<busy key> --count` | 0.74-0.86 s | 0.78-0.85 s (3.57 s cold), still stops at the 10,000-flow check limit |
| `flows list shape:<quiet key> --count` | 1.27-2.19 s | 0.21 s (0.58 s cold), 159 |
| `flows list shape:<busy key>` (a page of 50) | 0.01-0.02 s | 0.29-0.31 s |
| `flows list shape:<quiet key>` (a page of 50) | 0.26-0.45 s | 0.17-0.20 s |

Peak RSS is 29-39 MB in every case.

**The time bound.** `www.shop.test` has 63,768 flows. Every check reads
that host's flows through the set, or the 47,714 `status:500` flows; no
index joins the two. So a check still costs 40-70 ms, and the 2,000-check
bound took longer than before. Hence `FILTER_TIME` (5 s,
`crates/teapot-engine/src/commands/sitemap.rs`), measured on the command
context's clock from the first check. When it stops the walk, the answer
has `filter_cut: true` and the `filter-cut` advice says how many nodes
were looked at and which bound stopped it, for example: "--filter looked at
84 nodes in its time bound of 5 s, and stopped: the counts are lower
bounds; narrow with a host or --path". The check bound's advice now says
"looked at 2000 nodes, its bound of 2000, and stopped". Before, it named
2,000 whatever stopped the walk. Nothing else in the output changed.
Nodes a cut leaves unchecked are not counted, as before.

**The cost.** Each command with a `shape:` key that has a node now pays
for one scan of the odd rows (about 0.15 s on 1M flows) and builds the set
of the key's host. A busy key's page is therefore 0.3 s, against 0.02 s for
the old scan, which stopped at the page's end. The quiet key's page and
both counts got faster. The next step is the indexed `flows.shape_key`
column (a migration, M5), which makes both the busy page and a host's
checks one index range. A `--filter` that reads each host's matching flows
once, in place of one query per node, would also lift the time bound.

To repeat the after column, run the build and steps 1-4 above, then:

```sh
notes/m4-perf/t.sh 3 --project $P sitemap show www.shop.test --filter status:500
notes/m4-perf/t.sh 3 --project $P sitemap show big.test --filter method:GET
notes/m4-perf/t.sh 5 --project $P flows list shape:s1-fa300eef0f854fe078e63679f98996c5   # busy page
notes/m4-perf/t.sh 5 --project $P flows list shape:s1-f27e3a0fbd224e285e46e0b9157c4077   # quiet page
```

## C. The gate reads a request's names once (bn-3dh0)

Before: for an originated request `Gate::permit_for` ran `extract_names` for
the pass check, `check_originated` ran it again for the spelling rule, and
`Scope::check` canonicalised the destination and ran it a third time. On the
benchmark's request (`GET http://127.0.0.1:P/hello`, `Host` the same) that
is 3 x 2 + 1 = 7 UTS 46 passes per gate call (an address costs 1 per read;
a host name costs 2, the fixed-point check, so 3 x 4 + 2 = 14 for
`http://app.test/hello`). The HTTP/1 loop calls the gate twice per request.

Now: `permit_for` extracts once and passes the `Extraction` by reference to
`gate::scope::check_originated_extracted` and `Scope::check_extracted`
(`check_originated`, `Scope::check`, `dry_check`, `dry_check_raw` and
`permit_raw` keep their signatures; the last three also read once per
request now). 2 + 1 = 3 passes per call on the bench request (4 + 2 = 6 for
a host name). Nothing is cached between requests; the names live for one
decision.

| request | passes before | passes after |
|---|---|---|
| `http://127.0.0.1:18481/hello`, Host the same | 7 | 3 |
| `http://app.test/hello`, Host the same | 14 | 6 |

Counted in `scope::matcher::tests::an_originated_gate_call_reads_the_names_once`
(teapot-core; a deterministic count, no clock).

Why the decision cannot differ:

- `scope::matcher::tests::extracting_once_gives_the_old_verdict` (8,192
  cases) keeps the old `Scope::check` body as `reference_check` and holds
  `check` and `check_extracted` to it: same `Ok` or same `OutOfScope`
  (reason, source, host, narrow origin).
- `gate::scope::differential::the_gate_decides_as_it_did_before` (4,096
  cases) keeps the old `permit_for`, `check_originated`, `dry_check`,
  `dry_check_raw` and `permit_raw` and compares the same `Permit` or the same
  `Refusal` (code, message, fix), on a bound and an unbound gate, with
  relayed, job, replay and edited (content, destination) provenances.
  Generators: method (GET, CONNECT in two cases, OPTIONS), target (origin,
  `*`, authority, absolute with http/HTTPS/ftp), 0 to 2 `Host` headers, an
  absent request line, `CONNECT` authority and client and upstream SNI, a
  scope of 0 to 3 entries, destination host, port and scheme. Hosts come from
  a list with ports, IP literals, IDNA and mixed case, trailing dots,
  userinfo, an escape, a full-stop variant, empty and junk.
- Both were checked against mutants (the first wire name dropped from the
  scope's names; the spelling rule dropped): each fails.
