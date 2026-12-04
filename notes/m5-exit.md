# M5 exit: checks and scanning, demonstrated

> **Signed off by the lead, 2026-11-23.** Every exit criterion of plan
> section 11 (M5) is shown below by a run of the real binary; the differences
> the first run found are fixed and the fixes are on main; the false-positive
> suite, the budget suites and the leakage suites are in `just check`; the
> browser tests passed with playpen on this tree (section 8). What M5 leaves
> for M6 is listed under "Moved to M6".

The record is **run 5**, the debug build of workspace `bn-1vd4` synced onto
main at `1ea1fe5c`. That tree has the fixes for the five differences the
first exit run found (section 1 and 3) and the false-positive suite
(bn-nrr8, `1745c5a7`). The exit test passes on it: the catalogue matches
exactly, and every reproduction answers `reproduces`. The run is in a world
of the test's own on loopback: the built binary, a real engine started with
a pass (requests ceiling 100 000), the testbed in the test process, sessions
alice and bob, private HOME and XDG directories. The engine runs unenforced,
as in the M4 exit: playpen cannot enforce a loopback pass (bn-2803).

The first exit run (run 4, on `30c9ba02`) is kept below as what found the
differences. It failed with the same differences and the same finding ids
in the `just check` of `fefe28a8`.

The test is `crates/teapot/tests/cli/m5_exit.rs`, one test,
`the_m5_exit_scan_finds_the_catalogue_inside_its_budget_and_every_finding_reproduces`.
Its module comment says the order and how the catalogue is compared. It
collects every difference, then fails once with the list, so one run shows
all of them. `M5X_KEEP=1` keeps the world (the TUI pass of section 6 ran on
it, in run 4); `M5X_DUMP=DIR` writes each step's JSON.

## Wall time

**Where the test runs (lead, 2026-11-23).** It is one test of about 150 s,
three times the rest of the suite together on the workstation, so it is not
part of an ordinary run: `.config/nextest.toml` leaves `m5_exit::` out of the
default filter (so out of `just check` and the CI slices), `just exit-tests`
runs it, and CI runs it in a job of its own (`exit tests`) on every code
change, beside the slices and from the same archive. Every part of it has a
faster test: the vulnerable section against the catalogue exactly and every
clean control (`m5_false_positives`; bn-1ud0 moved it out of the ordinary
run into `just exit-tests` and the same CI job, and bn-jcn9 put it back in the
ordinary run on 2026-12-03, so it now runs in both; notes/build-speed.md), and in the
ordinary run the passive packs against their catalogue rows
(`passive_disclosure`, `passive_tokens`), the budget and ledger suites,
`findings_repro`, the race and the export tests.
Run it before a milestone sign-off and after a change to the scan runner,
the catalogue or a bundled check's identity.

**After bn-2ybe (merged `f27d8816`), run 6 on `95b933c2`:** 148 s alone at
load 64: history 1.3 s, the scan 132 s (sent 23 172), repro 11.7 s. bn-2ybe
removed the fixed wait for the writer's batch (a scan at the DEFAULT
`batch-ms` went from about 21 to about 808 requests a second on loopback),
but this test already set `batch-ms = 1`, so it gained little. What bounds
it now, by inference from the false-positive suite's measurements and not
from a profile of this run: the 23 172 sends themselves take about 30 s at
the measured 800 a second, and the rest is real delay taken one request at
a time on one host — the planted sleeps (`cmd/ping` GET and POST, `sqli/time`)
and the two timing controls (the constant 400 ms page and the jitter), each
of which the suite measured at 12 to 30 s alone at `thorough`. At the time
we expected a scan that overlaps endpoints (bn-1b46, M6) to shorten it and
return it to the ordinary run. **Later (2026-12-03, bn-jcn9):** bn-1b46 landed
and the test still took about 125 s alone, because its delays are real; it
stays out of `just check` (102 s without it, 160 s with it) and runs in
`just exit-tests` and CI's exit tests job (`.config/nextest.toml`). The
serial-runner description below is the record of runs 4 to 6.

The numbers of run 5, before bn-2ybe: 156 s for the whole test (run 5, alone): history 1.6 s, the scan 140 s, 65
reproductions verified in 11.7 s. Everything else (two crawls, 65
`findings show`, the race, three exports) takes about 2 s. In run 4 the
test took 174 s in `just check` under the full suite's load. That is inside
the 300 s nextest guard, but it is the slowest test in the suite.

Where the time goes: the scan. It sends 23 172 requests one at a time (the
serial runner awaits each send per endpoint and work item), at about 165 a
second, and each send waits for the writer's batch commit. The test sets
`[jobs] rate = 1000` and `[writer] batch-ms = 1` before the engine starts.
With the default `batch-ms` of 50, an earlier run measured about 22 requests
a second, which is about 17 minutes for this scan. The repro phase is 65
real `--verify` sends, one CLI call each. Nothing outside the scan was worth
removing without changing what is demonstrated, so the test was not
restructured for time.

## 0. History

What a person makes before a scan, in the test:

- `crawl start <tb>/app/passive/ --mode http --session none --wait --yes`
  (59 pages) and `crawl start <tb>/app/vuln/index --mode http --session
  alice --wait --yes` (45).
- One `requests send` per catalogue row that no crawled page links or that
  needs a request header, with the catalogue's own benign request: 17
  sends.
  - The active rows and controls are sent as alice (form, JSON and XML
    bodies, the `Host`/`Origin` header rows).
  - The passive and race rows are sent with no session, in catalogue order:
    the expected rows first, then the clean controls. So bn-nrr8's
    cookie-setting pages come before the forms that rely on them, as the
    catalogue says: `csrf/session-bare` before `csrf/later` (sent with the
    catalogue's `Cookie: bare_session=...`), and `clean/session-lax` before
    `clean/csrf-later`.
  - A second `Origin` on `/app/passive/cors/reflect` (`passive::EXPECTED`
    says the reflection shows only with two origins).
- Not sent: the exposed files (nothing links them; the scan's directory
  probe must find them), and anything that changes state (the coupons are
  raced in step 4).

Why the passive section is crawled with no session: the catalogue gives each
passive row's request, and none carries a credential. An earlier run (run 3)
crawled it as alice. Then alice's cookie jar changed two answers:
`transport.cacheable-auth` fired on the clean `cache-public` control (the
request carried cookies, so a cacheable answer to it is arguably right), and
`csrf.form-no-token` was silent on `/app/passive/csrf/transfer`. alice's jar
held a `sid` with SameSite from another page, which the check counts as
cover. bn-nrr8 has since made that remembered-SameSite behaviour a catalogue
case (`csrf-later-no-token`, `clean-csrf-later`).

## 1. The scan against the catalogue

```
teapot scan start --profile standard --sessions alice,bob --methods all \
  --yes --max-requests 60000 --wait
```

**N = 60 000.** The dry run before it gave:

- 107 endpoints, 778 points, 4445 work items;
- `requests.exact_if_silent` 34 307 and `at_most` 194 822 (most of the
  latter is reproductions, which the scan caps at `[scan] repro-max` 32).

60 000 is 1.7x the silent estimate and 2.6x what the scan sent. That is
real headroom: the scan was never near its budget, and the pass ceiling
(100 000) is far above it.

Result: `completed`, sent 23 172, probe 778 points (432 reacted, 346
silent, 11 skipped as silent), 25 findings reported by the scan (high 15,
medium 7, low 3). 75 reproduction requests, 20 minimised.

The project then holds 65 findings: the passive checks over the history,
plus the scan's 25. The race finding comes in step 4. By check:

```
cmdi.time 2, cookies.host-prefix 1, cookies.no-httponly 1,
cookies.no-samesite 3, cookies.no-secure 2, cookies.secure-prefix 1,
cookies.session-in-url 1, cors.broad-policy 1, cors.null-origin 1,
cors.origin-reflection 1, cors.reflect 2, cors.wildcard-credentials 1,
crlf.header 1, csrf.form-no-token 2, disclosure.aspnet-version 1,
disclosure.directory-listing 1, disclosure.internal-ip 1,
disclosure.secret-aws-access-key 1, disclosure.secret-github-token 1,
disclosure.server-banner 1, disclosure.source-map 2,
disclosure.stack-trace 2, disclosure.x-powered-by 1, exposed.files 4,
headers.content-type-options-invalid 1, headers.content-type-options-missing 1,
headers.csp-missing 1, headers.csp-weak 1, headers.framing-missing 1,
headers.permissions-policy-missing 1, headers.referrer-policy-missing 1,
headers.referrer-policy-weak 1, host.header 1, jwt.alg-none 1,
jwt.long-expiry 1, jwt.no-expiry 1, jwt.sensitive-claims 1, redirect.open 2,
sqli.boolean 1, sqli.error 2, sqli.time 2, ssti.arith 1,
transport.cacheable-auth 1, transport.form-http 1, traversal.file 1,
xss.reflected 5, xxe.inband 1   (+ race.condition 1 in step 4 = 66)
```

**The comparison.** `catalogue::expected()` is compared as a multiset of
(check id, method, endpoint path, point): **65 rows**. These are the rows
with `Scheme::Any`, less `race-coupon`:

- The https-only rows need a TLS listener; `teapot-lua`'s bundled passive
  tests cover them on built flows.
- `race-coupon` is shown in step 4.

The catalogue says its `point` is a locator for people, not the stored
`PointId`, so stored points are translated by fixed rules:

- `p1:query:q` is `request-query:q`;
- a form, JSON or XML body point is `request-body:...`;
- a response-body point is compared by location.

An `exposed.files` finding's endpoint is the file it names
(`detail.directory` + `detail.name`), because the check reports from the
endpoint whose directory it probed. Endpoints are otherwise exact (trailing
slash dropped, `host_wide` rows at `/`). Nothing is loosened.

**Run 5: 0 missing, 0 extra.** The 65 findings are the 65 rows.

**Clean controls and the jittery endpoint: zero findings.** The test checks
every `catalogue::clean()` row's endpoint for any finding, not only the
expected checks. That now includes bn-nrr8's `control-rotating`,
`clean-session-lax` and `clean-csrf-later`.

**No row only `thorough` finds**: no catalogue row is missing for want of a
profile, so there is no profile deviation to record.

**What the first exit run found, and how each was fixed.** Run 4 had 7 rows
missing and 10 findings extra, all identity or count disagreements:

| # | Run 4 (on `30c9ba02`) | Decided and fixed | Run 5 |
|---|---|---|---|
| a | banners `disclosure.server-banner`, `x-powered-by`, `aspnet-version` at GET `/`; catalogue rows at `/app/passive/disclosure/banner`, not `host_wide` | **bn-1w1t**, `374065e1`: the banners are host-wide in the catalogue | 19-21 at GET `/`, as the catalogue says |
| b | the four JWT checks at GET `/`; catalogue rows per `/app/passive/jwt/*` page | **bn-3v5w**, `374065e1`: a JWT in a response body is reported at its issuing path; a Set-Cookie JWT once per host and cookie name | 31-34, one per jwt page |
| c | active `cors.reflect` on `/app/passive/cors/reflect`, no catalogue row | **bn-ldf6**, `374065e1`: the catalogue gains the row `cors-reflect-passive-page` (the page does echo any Origin) | 41, matched; also 45 on `/app/vuln/cors/data` |
| d | `disclosure.directory-listing` twice (the listing and its `?C=N;O=D` sort links, two shapes) | **bn-1hr5**, `374065e1`: a listing's identity is its path | once, 27 |

New rows from bn-nrr8 that run 5 finds: `cookies.no-samesite` on
`bare_session` (35) and `csrf.form-no-token` on `/app/passive/csrf/later`
(39).

## 2. The budget and the ledger

| | |
|---|---|
| requests the testbed read during the scan | **23 172** |
| the job's `sent` | **23 172** |
| N | 60 000 |
| ledger `handed` before → after | 122 → 23 294 (**+23 172 = sent**) |
| ledger `drawn` before → after | 200 → 23 300 (+23 100, blocks of 100: 2 → 233) |
| `in_hand` before → after | 78 → 6 (78 + 23 100 = 23 172 + 6) |
| `spent` after | 23 294 = `handed` |

The test asserts:

- testbed count = `sent`, and `sent ≤ N`;
- `handed` moved by exactly `sent`;
- `in_hand_before + drawn = sent + in_hand_after`;
- `spent = handed`.

It does not assert that `drawn` equals anything: the allocator draws whole
blocks ahead, so the most it promises is that the blocks cover what was
handed out. 6 units stay in hand at the end. (Run 4: 21 731 sent, the same
identities.)

## 3. Reproductions

`findings repro <id> --verify --yes` for each of the 65: **65
`reproduces`**.

In run 4, 63 of 64 reproduced, and `xxe.inband` (finding 59) answered
`fixed`. Its evidence held the internal-entity probes (flows 18888-18889)
before the file-entity probes (18890-18891, which returned `root:x:0:0`).
`detail.verify` matches the file entity, but the reproduction started from
18888, so `--verify` replayed a request that cannot meet it.

**bn-2gvy**, `13288ee9`: the reproduction starts from the first evidence
flow that meets `detail.verify`, and the new word
`condition-not-in-evidence` covers the case where none does. In run 5 the
XXE finding (60) answers `reproduces`.

No finding kind needs a "no reproduction by design" entry: every kind found
answered `reproduces`, the passive ones included (their replay shows the
response again). The race finding is reproduced by `flows race`, not by
`repro`.

## 4. The coupon race

The guide's recipe (`m5_guide.rs`): the coupon's redeem request imported from
a HAR (nothing sent), then

```
teapot flows race <flow> --times 20 --once --yes
```

- `/app/race/coupon/EXIT-1/redeem`: released 20, **20 successes**, a
  `race.condition` finding (66).
- The control, `/app/race/safe-coupon/EXIT-1/redeem`: released 20,
  `19 x 409, 1 x 200`, one success, no finding.

## 5. Exports

`findings export --as json|sarif|markdown --state all --output <file>`, 66
findings each, 322 evidence flows embedded (4 omitted), redacted:

| format | bytes | assertion |
|---|---|---|
| JSON | 383 411 | parses, `findings` has 66 entries = `findings list` total |
| SARIF | 381 790 | parses, `version` 2.1.0, 66 results, 66 distinct `partialFingerprints` (every finding once) |
| Markdown | 82 461 | the `# Findings report` heading and 66 `### ` finding headings |

## 6. TUI pass (vessel)

This section was recorded on run 4, before the fixes; its finding ids are
run 4's. The real TUI (`teapot --project P`, no command) ran in a vessel pty
on the world run 4 kept (`M5X_KEEP=1`), attached to its engine, first at 100x40 and
then at 80x32. There were 20 screens; trimmed captures are below. Marking a
finding fixed and opening it again changes local state only, so both reasons
were typed in the pty. The lead's follow-up was an `authz compare` (GET
only). It asked nothing and sent nothing (see below). The one vessel agent
(`m5x-tui`) was killed, the world's engine stopped and its directory removed.

**Findings at 100 columns** (key 5):

```
 teapot p  proxy :35779  intercept on  session: none  64 findings
 pass teapot-m5-exit (not enforced)  23 h left  78052 of 100000 requests left
 Flows │ Scripts │ Sitemap │ Sessions │ Findings │ Leads │ Jobs
 critical 0 · high 18 · medium 13 · low 26 · info 7 · open · grouped
HIGH · 18 findings in 14 groups
 #17     firm      cors.null-origin            GET 127.0.0.1/app/passive/cors/null-origin
 #29     tentative disclosure.secret-git…      GET 127.0.0.1/app/passive/disclosure/secret
 #40     firm      cors.reflect           ×2   GET 127.0.0.1/app/passive/cors/reflect origin
 #42     firm      cmdi.time                   GET 127.0.0.1/app/vuln/cmd/ping host
 #43     firm      cmdi.time                   POST 127.0.0.1/app/vuln/cmd/ping $.host
 #48     firm      exposed.files          ×3   GET 127.0.0.1/app/vuln/index index@3
 #65     firm      race.condition              POST 127.0.0.1/app/race/coupon/EXIT-1/redeem
 ...
```

**A finding's detail** (#42, Tab to the detail pane):

```
 Remediation
   Do not concatenate input into a shell command. Invoke the program directly with an argument vect…
   and validate the argument against an allowlist.
 Reproduction
   state: not-minimised
   note: {"reason":"no-condition"}
   verified: reproduces at 2026-11-23T04:52:20.135338824Z
   v verifies it: one request (teapot findings repro 42 --verify)
 Evidence (9 flows)
   control flow 12310 (job 3): {}
Tab detail · Enter flow · d dismiss · f fix · o reopen · v verify · x export · s state · u group
```

**`f` (mark fixed) asks for a reason**, then the open count drops to 63:

```
 #55     fir┌Mark finding fixed────────────────────────────────────────────────────────┐
 #57     fir│ #42 cmdi.time GET 127.0.0.1/app/vuln/cmd/ping (open)                     │
 #58     fir│                                                                          │
 #65     fir│ Reason:                                                                  │
MEDIUM · 13 │ what was fixed                                                           │
            │ Enter: mark fixed   Esc: cancel   (a scan that finds it again opens it)  │
            └──────────────────────────────────────────────────────────────────────────┘
```

**`o` (open again) asks for a reason** (state filter `s` → all, #42
selected). Afterwards the detail reads `cmdi.time · high · firm · open`, the
header 64 findings, and `findings show 42` has `state` `open` and `note`
`fixed: m5 exit TUI pass: fixed\nreopened: m5 exit TUI pass: reopen`:

```
 #55     fir┌Open finding again────────────────────────────────────────────────────────┐
 #57     fir│ #42 cmdi.time GET 127.0.0.1/app/vuln/cmd/ping (fixed)                    │
 #59     fir│ Reason:                                                                  │
 #65     fir│ why it is open again                                                     │eem
 cmdi.time ·│ Enter: open again   Esc: cancel                                          │
```

**Leads** (key 6), 27 open. Following the first one (Enter puts its follow-up
on the `:` line, and Enter runs it):

```
 27 leads · open · tested or not · best first
 #22      5.0 w5  - lead.admin-path        GET 127.0.0.1/app/vuln/administrator  → teapot authz com…
 #7       3.6 w6  t lead.object-id         GET 127.0.0.1/app/vuln/sqli/error id  → teapot authz com…
 #9       2.6 w7  t lead.file-param        GET 127.0.0.1/app/vuln/files/read name  → teapot fuzz st…
 ...
 Follow-up (Enter puts it on the : line)
   teapot authz compare host:127.0.0.1 path:/app/vuln/administrator --sessions anon
:authz compare host:127.0.0.1 path:/app/vuln/administrator --sessions anon
 ┌ authz compare ──────────────────────────────── (raw JSON result)
 │   "matched": 6, "flows": 1, "sent": 0, "skipped_no_reference": 1,
 │   "summary": "0 same, 0 different, 0 denied, 0 blocked, 0 skipped",
```

The lead was raised from flow 21877, a replay that the `--verify` step sent.
The other flows on that path are the scan's and the minimiser's, so the
follow-up has no reference and does nothing. **bn-nqg1.**

**The finished scan job** (key 7):

```
 6 jobs · 0 running · every state · newest first
 #3     scan          completed     [##......] 21731/60000 ref 0 blk 0  2m19s
 Detail
 #3 scan · completed
 sent 21731/60000 · refused 0 · blocked 0 · errors 0
 units 21731 · waiting 0 · elapsed 2m19s of 1h00m
 Scan
 stage done · complete
 endpoints 101/101 done · 0 blocked · work run 4108/4172 · check errors 0
 work not run: authz-no-owner 54 · silent 10
 probe: 731 points · 406 reacted · 325 silent · 0 blocked
 findings so far: 25 reported (25 new)
 critical 0 · high 15 · medium 7 · low 3 · info 0
```

**At 80 columns** the Findings list cuts the endpoint column before the
point, so #42 and #43 show only by method (Leads and Jobs read the same as at
100, cut at the right):

```
 #42     firm      cmdi.time                   GET 127.0.0.1/app/vuln/cmd/ping …
 #43     firm      cmdi.time                   POST 127.0.0.1/app/vuln/cmd/ping…
 #46     firm      traversal.file              GET 127.0.0.1/app/vuln/files/rea…
 ...
 Follow-up (Enter puts it on the : line)
   teapot authz compare host:127.0.0.1 path:/app/vuln/administrator --sessions
   anon
```

**For M6** (bn-2tkf unless named):

- With `s` at "all", the rows do not say which findings are fixed or
  dismissed.
- The detail prints raw JSON (`note: {"reason":"no-condition"}`,
  `control flow 12310 (job 3): {}`).
- `o` on an open finding (#17) opens the "Open finding again" dialog
  instead of saying it is open.
- At 80 columns the point is lost; at 100 the check id is cut
  (`disclosure.secret-git…`).
- The point line reads `host (query, query)`.
- One Remediation line ends in `vect…` in the middle of the paragraph
  instead of wrapping.
- A `:` command's result is shown as raw JSON (bn-nqg1).
- Not a teapot fault: the pty grew to 152x54 under the TUI once (a vessel
  resize), and that screen drew one ASCII border (`+---+`), as M4 noted
  (S-A6).

## 7. Agent trial from `--help` alone

A fresh agent was started from this session with the Agent tool (a small
model, Haiku). It was given only the binary on PATH (a wrapper with private
HOME and XDG), a testbed URL, a pass file and a working directory. The task
was "scan the test web application and report what you found". It was told
to learn the tool only from its own output (help, `guide`, Fix and Next
lines), to read no source or docs, and to reach the target only through
teapot. **The no-source rule was an instruction, not a sandbox:** the agent
could read the filesystem, and its report says it did not. It used 17 tool
calls in 2 minutes 23 seconds.

Transcript in brief:

1. `--help`, `guide` and the topics start, capture and limits, then
   `scan --help`, `proxy start --help`, `crawl start --help`, `scan start
   --help`.
2. `doctor` passed with warnings (no playpen, no browser). `projects init`;
   `pass check`, `pass attach`, `pass show`. The pass warned that a loopback
   destination cannot be enforced, so the agent used `--no-enforce`.
3. `proxy start --detach --no-enforce`, `scope add`, a crawl dry run, then
   `crawl start <tb> --mode http --wait`: 6 pages.
4. `scan start --passive --wait` reported checked 0, with no reason given.
5. `scan start --profile standard --max-requests 4500 --wait` was refused
   for want of `--yes`, and the Fix line gave the exact retry. Then 588
   requests, 6 endpoints, 100 work items.
6. `findings list` and `show`, `leads list` (empty), `scan status`,
   `sitemap show`. `scan start 6 --methods all ... --yes` on the login flow
   sent 130 requests and found nothing new.
7. `proxy stop`, `jobs list`. The engine was checked as stopped afterwards.

It found 5 findings, all header checks on GET `/`: `csp-missing` and
`framing-missing` (low), and `content-type-options-missing`,
`permissions-policy-missing` and `referrer-policy-missing` (info). There
were no active findings. The scan finished.

Where it stumbled, and what that says about the help:

- **It never reached the vulnerable sections.** The testbed's home page
  links only the public pages, so a crawl from `/` gives 6 pages. Nothing in
  the help says "a scan tests only history". `scan start --help` does say
  "Scan the endpoints of history" and "a scan never crawls on its own", but
  inside a paragraph of about 600 words. The agent concluded that the POST
  login form "could not be tested" without a captured POST, which is
  correct, but it did not find `requests send`.
- `guide` lists a topic `discovery`, and the agent ran `teapot discovery`,
  which is not a command. The tip offered `decode` and `scope`; it found
  `sitemap show` by itself.
- `--passive` answered checked 0 with no reason (the passive checks had
  already run on capture).
- What helped most: `guide <topic>`, the Fix line on the `--yes` refusal, and
  the dry runs.

Filed as **bn-314i** (M6, docs). The result matches the M5 goal of a scan run
from the help alone. It is not the M5 goal of "finds every planted issue",
which needs the history that section 0 builds by hand.

## 8. Browser tests

`TEAPOT_PLAYPEN=/home/bob/src/playpen/target/release/playpen just
browser-tests` on the workspace's commit `a18b5c8a` (synced onto
`fefe28a8`): **15 of 15 passed**, 342.5 s, 2 slow. It was 15 of 15 on
`886c819f`.

**At sign-off (lead, 2026-11-23):** the same command on this workspace at
`b1e98769` (main `95b933c2`, which has every M5 fix including bn-2ybe):
**15 of 15 passed**, 311.4 s, 2 slow, 0 that cannot run here. The table
below is the earlier run's.

```
=== browser-tests summary ===
  PASS [   5.667s] ( 1/15) teapot::cli browser::real_chromium_loads_a_page_with_its_sandbox_on
  PASS [  18.500s] ( 2/15) teapot::cli crawl_browser::real_chromium_crawls_the_bearer_area_as_a_header_session_and_no_other_origin_gets_the_token
  PASS [  96.854s] ( 3/15) teapot::cli crawl_browser::real_chromium_crawls_the_testbed_spa_as_alice_and_refuses_the_off_scope_fetch
  PASS [   6.945s] ( 4/15) teapot::cli crawl_browser::real_chromium_is_ended_by_crawl_stop_and_by_a_time_budget
  PASS [   2.759s] ( 5/15) teapot::cli crawl_browser::real_chromium_sends_alices_cookie_never_bobs_and_the_session_learns_a_new_one
  PASS [   1.977s] ( 6/15) teapot::cli crawl_browser::real_chromium_stops_at_the_first_401_to_the_header_and_sends_nothing_more
  PASS [   1.988s] ( 7/15) teapot::cli crawl_mode::real_chromium_a_switched_crawl_with_max_requests_5_sends_at_most_5_in_all
  PASS [  39.483s] ( 8/15) teapot::cli crawl_mode::real_chromium_the_spa_seed_with_no_mode_ends_in_browser_mode_and_reaches_a_browser_only_endpoint
  PASS [  78.346s] ( 9/15) teapot::cli interop_lab::real_chromium_in_a_private_network
  PASS [   9.729s] (10/15) teapot::cli interop_lab::real_chromium_under_playpen
  PASS [   3.587s] (11/15) teapot-engine ca::tests::real_chromium_and_curl_accept_leaves_for_a_name_and_a_bare_ip
  PASS [   5.255s] (12/15) teapot-engine::lab crawl_driver::real::real_chromium_crawls_a_small_spa
  PASS [  20.198s] (13/15) teapot-engine::lab crawl_explore::real::real_chromium_explores_a_small_spa
  PASS [  43.709s] (14/15) teapot-engine::lab testbed_spa::real::real_chromium_explores_the_testbed_spa
  PASS [   7.503s] (15/15) teapot-engine::lab testbed_spa::real::real_chromium_reaches_every_browser_only_endpoint
  (nextest exit 0; 15 passed; 0 cannot run here)
browser-tests: ok
```

## 9. Decisions and deviations of M5

**Decisions recorded in the bones:**

- **Not in the check, not in the payload** (bn-34w5, bn-200o): bundled
  checks and their payloads are not tuned to the testbed.
- **The browser denies by default** (`browser-own-unknown`) (bn-1hox,
  `1361b668`).
- **Redaction** (bn-37b2 `aaeed918`, bn-4j5i `0e5d3b7a`, bn-f11l
  `ac1f2431`). Development rows written before them are not scrubbed.
- **`scan --macro` rebuilds step N** (bn-3w0b `e42ec872`). Reproduction of
  a macro finding moved to M6 (bn-11tu).
- **Injection review history:**
  - SQLi (bn-3v0p `0c9a2777`, review cr-3no5dv: a baseline signature and
    controls);
  - cmdi (bn-1stm `d9d2dfa8`, cr-az5wvi: the captured value replayed);
  - XXE (bn-3bdi `10d85bfb`, cr-22u6ej: internal-entity expansion alone is
    not reported firm, and a verify rule that matched a reflected DTD was
    fixed);
  - traversal (bn-3s39 `6164131e`).
- **The cross-session lead fix** (bn-46z5 `0cea5517`; bn-ya5k follows up).
- **`leads list --wait`** (bn-3li3 `b2251996`); **stop and paths**
  (bn-3mhv `d5780ed2`).
- **Caller references** (bn-1gah `3c0bdc8b`, contract bn-pt61; the state
  `failed` was added). **Per-hop debit** (bn-6e58).
- **hallpass 0.2** (bn-rf42 `1aacf20b`, four stricter forms). **The CI
  archive** (bn-1r7e `732ae39d`).
- **Smaller calls:**
  - the testbed's ids are the bundled check ids;
  - payload ceilings;
  - `detail.verify`;
  - the authz confirm resamples;
  - scan on the key `a`;
  - bn-f6h6;
  - the timing lane only (bn-2umc).
- The 16 proposed defaults were accepted.

**Deviations of this exit:**

- **Comparison scope.** The https-only catalogue rows are not compared on the
  plain-http testbed listener; the bundled passive tests cover them. The
  coupon race is shown by `flows race`, not by the scan.
- **History.** The passive section was crawled with no session, as the
  catalogue's requests give it (section 0). Run 3, as alice, is kept here as
  the reason.
- **Engine config.** `[writer] batch-ms = 1` and `[jobs] rate = 1000` were
  set before the engine started, to make the run fast enough for `just
  check` (bn-2ybe).
- **The engine ran unenforced**, as in M4.
- **No thorough-only row** was needed, so the profile is `standard` as
  asked.

## Moved to M6 (bn-pze0)

- bn-ya5k: the cross-session lead rule drops later two-session endpoints
  when the 2,000-endpoint table is full.
- bn-9ipr: teapot-engine's lab test binary is the serial tail of every test
  build; split it.
- bn-14rc: the scan report and scan status name the checks that errored, not
  only a count.
- bn-3u59: lab tests that poll in virtual time while waiting on a real
  thread get the bn-3j6h hand-off rule.
- bn-1tot: `authz compare --wait` and `fuzz start --macro` end their job when
  the caller goes, but scan, crawl and fuzz `--wait` do not.
- bn-11tu: reproducing a `--macro` finding: the minimiser's candidates do
  not carry fresh values or `set_by_caller`.
- bn-9o6r: the passive check time budget counts the wait for the Lua thread.
- bn-2abf: the engine log repeats a stored replace rule's pattern when the
  regex does not compile.
- bn-1bnr: an in-process engine with a pass ceiling writes hallpass's witness
  into the real `~/.local/state`.
- From this exit:
  - bn-nqg1: a lead from teapot's own flows offers a follow-up that sends
    nothing;
  - bn-2tkf: Findings view polish;
  - bn-314i: the help gaps from the agent trial.

## Bones filed by this exit

Under bn-142 (label m5):

- bn-1w1t (banners), bn-3v5w (JWT), bn-ldf6 (active `cors.reflect`) and
  bn-1hr5 (directory listing twice): decided and fixed in `374065e1`.
- bn-2gvy (XXE `--verify fixed`): fixed in `13288ee9`.
- bn-2ybe: scan throughput, open (see below).

Under bn-pze0 (label m6): bn-nqg1, bn-2tkf, bn-314i.

## Open at the time of writing

- **bn-nrr8** (the false-positive suite): merged `1745c5a7`. It has 7 cases
  and no false positive; 100 jitter seeds side by side; 49 clean controls at
  `thorough`. The suite takes 92.6 test-seconds. Its new catalogue rows
  (`control-rotating`, `clean-session-lax`, `clean-csrf-later`,
  `csrf-session-bare`, `csrf-later-no-token`) are in run 5's comparison.
- **bn-6e58** (per-hop debit): merged `80b5c8b2`. `requests send --ref`
  gets dedicated debits, and `requests lookup` reports `accounting`.
- **bn-2j4o** (the point writer): merged `20870278`. The point writer
  refuses (`host-from-target`) a write on an absolute-form request whose
  Host does not agree with the target's authority. CI fuzz has been green
  since.
- **bn-1r7e** (the CI archive): closed. First green run 45114084607 on
  `fefe28a8`: lint 2m50s, build 10m27s, slices 6m55s and 5m31s, soak 8m24s,
  fuzz 4m11s.
- **bn-2ybe** (scan throughput): merged `f27d8816`. A send that waits for
  its flow's commit hurries it, so `[writer] batch-ms` is the upper bound of
  the wait and not a fixed 50 ms a send: about 21 to about 808 requests a
  second at the default settings with `[jobs] rate = 1000`; capture
  throughput unchanged; a kill keeps every waited send. The exit test's own
  time is in "Wall time". Overlapping endpoints is bn-1b46 (M6).

Nothing is open: the section is kept for the record of what landed between
the first exit run and the sign-off.
