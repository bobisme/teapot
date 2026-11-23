# M4 exit: sessions and discovery, demonstrated

> **The record** is the final build: release binaries of `main` at
> `701744a6`, after the last M4 merge (bn-wg0a). Session A (TUI), the
> capture check, session B's second attempt and the audit ran on it. M5 work
> merged before it is on the build but nothing in the sequence uses it:
> the Lua error shape `e28c0edb`, the scan planner `5422653e`, check
> registration `a4311a0f` (its `checks` lines are in the root help, not used),
> the CI change `4c81e0be`, insertion points `17ebd9d8`, the findings store
> `02ed8a68` and the active testbed section `757375f6` are not touched; two
> are underneath steps the sequence takes: baselines `97e2b88a` (`authz
> compare` judges through `teapot_core::baseline` when it has a second
> reference) and the timing lane `d96766f1` (`units` always counts a job's
> sends). Every compare mark, matrix cell and unit count of session A is the
> same as on `1347e16f` (crawl 137 units, compares 40 and 4, the pass 211
> spent). Session B's first attempt ran on `8829a42b` (before bn-y9m6,
> bn-32pm and bn-wg0a; section 4 says what that changes); a first recording
> of session A on `1347e16f` found bn-wg0a (section 5). The `just check` of
> the commit that adds this record ran on the newer main it was synced to
> (`m4_exit.rs` passes there too). The phase 1 dry runs (`e14f17c1`, `38d88c50`) are
> kept below, marked, as what found the defects; per the M2 exit lesson none
> of their output is the record.

The run is on the loopback testbed with the engine started `--no-enforce`:
playpen cannot enforce a pass whose destinations are loopback addresses (inside
the sandbox, loopback is the sandbox's own). bn-2803 made that a clear refusal
with the `--no-enforce` fix instead of a start that fails with an unhelpful fix;
it did not (and cannot) make a loopback pass enforceable. So this is an
**unenforced run**, as plan 11 M4 allows: teapot's own gate (scope and pass) is
what stands between the crawl browser and the off-scope peer, and `pass show`
says `enforceable=false` with the reason.

Plan 11 asks five things of M4: "crawl the testbed while authenticated,
including its single-page section, whose API endpoints only the browser crawl
can reach; a page script's request to an off-scope host from the crawl browser
is refused; `authz compare` finds the planted IDOR; the checkout macro replays
with a rotating token and passes `macros verify`; the dropped-connection
endpoint is recorded as unknown outcome and its counter shows one action, not
two."

## 1. Plan 11, M4 exit criteria

| Criterion | Session A (TUI, final build) | Session B (CLI, small model) | In `just check` |
|---|---|---|---|
| Authenticated crawl, including the single-page section | shown: palette crawls, `jobs: 1`, Sitemap (steps 2, 3) | shown (first attempt) | the HTTP part (`m4_exit.rs`); the browser part in the ignored real-Chromium tests |
| The page script's off-scope request is refused | shown: refused flows in Flows, peer 0 connections (steps 2, 4) | shown, peer 0 connections (first attempt) | ignored real-Chromium tests |
| `authz compare` finds the planted IDOR | shown: the matrix, the IDOR cell, the diff, both directions (steps 5 to 7) | shown (first attempt) | `m4_exit.rs`, `authz_compare.rs`, `authz_matrix.rs` |
| The checkout macro replays with a rotating token and passes `macros verify` | shown: recorded, two runs (+1 order each), `verified` (steps 8 to 10; run and verify confirmed by the CLI) | shown (second attempt): 5 rules, `check` ok, +1 per run, `verified` +2 | `m4_exit.rs`, `macros_record.rs`, `macros_verify.rs` |
| The dropped-connection endpoint: unknown outcome, one action | shown: outcome-unknown, `act_drop_get` +1 (step 11) | shown, `act_drop` +1 (first attempt) | `m4_exit.rs`, `macros_run.rs`, `crawl.rs` |

## 2. bn-2bre acceptance criteria

| Criterion | Met | Shown by |
|---|---|---|
| Each of the five exit criteria shown in both sessions, with commands and outputs | yes (session B over two attempts: B1 to B3, B5 on the first, B4 on the second) | sections 4 and 5 |
| act-drop counter exactly 1 per call, from `/app/_counters`; IDOR found with no false positive on the catalogued controls | yes | sections 4 and 5 |
| The audit table: every closed M4 bone, its merge commit; none missing | yes: 99 of 99, one merge each | section 6 |
| The final run is on binaries built from main after the last M4 merge (commit recorded) | yes: `701744a6` | the banner above |
| Plan 11 M4 marked done with the date; follow-ups filed; bn-22b carries the findings | yes | `notes/plan.md` 11; sections 8 to 11 |

## 3. The world

`notes/m4-exit/world.sh` builds the release binaries (`cargo build --release
-p teapot -p teapot-testbed`, through the shared build lock), and starts, all on
loopback:

- a counting peer on `127.0.0.2:<port 0>` (`notes/m4-exit/counter.py`, the M2
  exit's listener: it answers nothing and writes `connections N bytes M`);
- the testbed on `127.0.0.1`, ports 0, with `TEAPOT_TESTBED_SPA_OFFSCOPE` set
  to `http://127.0.0.2:<peer port>`: the SPA's `partners` view makes the
  browser fetch `<peer>/app/api/spa/hello`;
- a private project, HOME and XDG directories under the workspace's `target/`
  (on disk), and a 0700 runtime directory under `/tmp` for the control socket
  only;
- a pass (`[ceilings] requests = 600`, valid from an hour before to a day
  after the start) that lists the testbed's two ports AND the peer's port: so
  only teapot's scope stands between the crawl browser and the peer, as in the
  M2 exit;
- the engine: `teapot --no-enforce proxy start --detach --listen 127.0.0.1:0
  --pass <pass>`, then `scope add 127.0.0.1`.

It prints the ENVIRONMENT NOTE session B is given (binaries, exports, testbed
URL, users and passwords, which are testbed fixtures, the proxy address, the
peer and how to read it, the pass, `/app/_counters`, the five tasks).
`notes/m4-exit/teardown.sh` stops the engine (`proxy stop`, then its recorded
PID if it is still ours), the testbed and the peer by their recorded PIDs, and
removes the runtime directory. `notes/m4-exit/session-a.sh` drives session A.
`M4X_WORLD=NAME` gives a world of its own under `target/scratch/NAME` (its own
testbed, peer, project and engine): session B, session A and the `@last`
check each ran in their own, so no two drove one project and each world's
counters move by its own session alone. `notes/m4-exit/at-last.sh` is the
capture check (section 4), `notes/m4-exit/audit.sh` the audit (section 6).
`world.sh` writes the commit the binaries were built from.

## 4. Session B: CLI only

A fresh small-model agent, started by the lead with only the environment
note, on its own world. Its transcript stays with the lead; its report is kept
with the run; its sticking points went to bones.

### Session B, first attempt (release build of `main` at `8829a42b`)

Tasks 1, 2, 3 and 5 done; task 4 (the checkout macro) not done. The record of
those four stands at `8829a42b`; one M4 merge came after it that touches what
they used: bn-y9m6 (`@last`), and the agent did not capture with `@last` (its
one try was refused `not-a-login`; both sessions were captured by flow id).

- **1. Crawl.** HTTP crawls of `/app/home` (5 pages: public only) and
  `/app/account` (12 pages, logout and delete avoided), then the browser crawl
  of `/app/spa` (8 pages, 136 units, `#btn-delete` avoided). `sitemap show
  127.0.0.1`: 26 nodes, `/app/api/me` and the SPA API (`config`, `items`,
  `items/{id}`, `lookup`, `pulse`, `summary`) with the SPA pages.
- **2. Off-scope.** Flows 139 and 145, `127.0.0.2:<peer>/app/api/spa/hello`,
  refused `out-of-scope`, nothing sent; the peer `connections 0 bytes 0`,
  `spa_offscope_hits 0`.
- **3. IDOR.** `authz compare 'path:/app/api/*' --sessions bob,anon --all
  --wait` (job 4: 94 flows, the SPA API's included), then `authz matrix`: the
  orders row alice `R` (her reference reads included bob's order 1003, and
  got it: the IDOR from alice's side), bob `So` (`same`: the diff differs only
  in `fetched_at` and `request_id`), anon `N 401`; invoices `R N N`; the
  catalogue public.
- **4. Checkout macro: not done.** The note said "three steps" and did not
  name them; the agent found `GET /app/checkout`, `POST /app/api/basket` and
  `POST /app/checkout/confirm` by trial but got `403
  csrf_token_missing_or_stale` and `409 stale_checkout_token` (a page load
  between the basket and the confirm rotates the checkout token) and never
  reached `macros record`. The note now names the three steps with their
  methods, fields and rotating tokens (section 3); a second session (below)
  runs task 4 on the final build.
- **5. Act-drop.** `requests send POST .../app/api/act-drop --session alice`:
  exit 2 `outcome-unknown`, flow 584 interrupted and tagged; `act_drop` 0 -> 1,
  `act_drop_get` 0.

**Units, reconciled exactly** (the agent's own sum was 534; `pass show`:
spent 532 of 600). The jobs' reports: crawls 5, 12 and 136, `authz-compare`
374; direct sends 5 (four `requests send`, flows 180 to 183, and the act-drop
POST, 584): 532. The agent counted the compare's PLANNED 376 (94 flows x 4:
two reference sends, bob and anon); flow 183 (alice's GET of
`/app/api/invoices/1003`) answered `403`, so its two references were sent and
both candidates skipped `reference-not-ok`: 374 sent. Free, as designed: 43
flows through the proxy (the agent's own curl, not originated by teapot) and
the browser crawl's 9 refusals (7 `browser-own-traffic` to Google services, 2
`out-of-scope` to the peer). At the peer: the testbed's `app_requests` 570 =
the flows that reached `/app/` (crawl 148, replay 379, proxy 43); teapot's
originated sends, crawl 148 + 5 outside `/app/` (robots, sitemap, favicon) +
replay 379 = 532 = the ledger.

**Its sessions** (bn-y9m6 check): alice captured `--from 14` (a `POST
/app/login` with `username=alice`), bob `--from 179` (`username=bob`); bob's
candidate for `/app/api/me` (flow 556) answered `{"user":"bob"}`, `different`
from alice's. Both hold the right user: the authz evidence stands.

Sticking points, each with where it went:

| # | Sticking point | Bone |
|---|---|---|
| 1 | `teapot` not on PATH; the note gave only paths | the note (fixed: PATH in the exports) |
| 2 | `sessions capture --from @last` took the account GET after the login (`not-a-login`); the fix line did not name the login | bn-y9m6 (M4) |
| 3 | the login POST sent multipart (`--form-string`): `403` "form expired" three times | the note (fixed: urlencoded) |
| 4 | `crawl start --dry-run` printed `units 10000` beside `units_left 600` | bn-32pm (M4) |
| 5 | the crawl from `/app/home` reached public pages only; a second seed was needed | the note (fixed: `/app/account` as the seed) |
| 6 | `--all` is in no guide topic; the dry run without `--all` did not show what `--all` would cost (36 against 376 units) | bn-32pm (M4) |
| 7 | `authz matrix 'path:/app/api/*'` refused with a `--help` fix | bn-32pm (M4) |
| 8 | compare said "check" where the matrix said `So`; "seen in" repeated on every note line | bn-32pm (M4) |
| 9 | `flows list 'refused'` matched nothing with no hint of `is:refused` | bn-32pm (M4) |
| 10 | the refusal of the peer printed `Fix: teapot scope add 127.0.0.2` though the note says never to | not placed: for the lead |
| 11 | `macros create --from 576,559,580` reordered the steps by flow id, silently | bn-32pm (M4) |
| 12 | `macros create` lists unexplained values with no next step for a rotating token | not placed: for the lead |
| 13 | the note did not name the checkout's three steps | the note (fixed) |
| 14 | no advice on an outcome-unknown flow (`flows show 584`: only `Next: flows export`) | bn-32pm (M4) |
| 15 | `proxy status` text is one long line | bn-32pm (M4) |
| 16, 17 | a stray `curl -o /tmp/x`; the shell guard blocked a heredoc | not teapot |

### Session B, second attempt (task 4 and a capture `--from @last`, final build)

The lead ran a second small-model agent against world B on the final build
(`701744a6`, world `m4-exit-b3`), from the `ENVIRONMENT.md` note, to do the one
task the first attempt had not: **task 4, the checkout macro**, plus a capture
`--from @last` right after a login (the thing bn-y9m6 broke). The agent used
`--yes` on the two level-2 commands; it typed no confirmation phrase and never
ran `scripts trust`.

- **Task 4 (the checkout macro), done.** The agent recorded the three steps
  (`GET /app/checkout`, `POST /app/api/basket`, `POST /app/checkout/confirm`)
  with **5 correlation rules** over the rotating CSRF and checkout tokens, and
  the session's `sid` written as `{{session.cookie.sid}}` (no credential
  value). `macros check` exited 0 (`ok`, `complete`, `responses_checked`) with
  **no `unexplained-values` / record-again advice** — bn-wg0a holds on the
  build being recorded. Run twice: `orders_placed` 1 -> 2 -> 3. `macros verify
  --yes`: `verified`, the counter 3 -> 5 (verify runs the macro twice, so it
  places the +2 itself).
- **The capture check.** `sessions capture alice --from @last` right after
  alice's login: `login_identity {field: username, value: alice}`, flow 20,
  `sid=sess-0002` — the newest login, not the one before it. bn-y9m6 holds.
- **Pass:** 12 of 600 spent (this session sends little).

So across the two attempts every one of the five criteria was shown by a
small-model agent driving the CLI from the note alone: crawl, off-scope
refusal, the IDOR and the controls (first attempt, section B1 to B3 and B5),
and the checkout macro with a rotating token through `macros verify` (this
attempt, B4).

**The agent-friction the exit surfaced** (the point of running a small model:
what a real agent trips on). Only (3) is a defect; it is filed. The rest are
wording, left for M5 polish:

1. `macros record --session alice` fails if the session does not exist, and
   `macros record --help` does not say the session must already exist.
2. `sessions capture --from @last` still needs the NAME positional (minor; the
   help shows it).
3. **bn-ptz7 (bug, filed):** a capture prints "the login set no cookie ... may
   have failed" although the login response set `sid` and the capture stored
   it. Found and filed by this exit; not fixed in M4.
4. `macros stop`'s value listing labels the session's own `sid` under
   "unexplained" with `kept=session-cookie` and no legend (a wording nit; this
   is not the bn-wg0a advice, which is correctly gone).
5. `sessions capture --help` does not say `--replace` also replaces the
   session's stored secrets and login macro.
6. `macros verify --help` does not say verify itself places the orders (the
   counter rose by 2).

### The capture check on the final build

`notes/m4-exit/at-last.sh` with `ROUNDS=20` on a world of its own (`701744a6`):
20 logins through the proxy, alternately alice and bob, each followed at once
by `sessions capture <user><n> --from @last`. **20 of 20 captures took the
login just made** (login flows 2, 4, ..., 40; each POST's `username` the
session's user), and each capture names it: `login_identity {field:
username, value: <user>}`. On `8829a42b` the same check (6 rounds) took the
login before it every time (bn-y9m6).

**Dry run (phase 1, by the bn-2bre worker, CLI only, `e14f17c1`).** Every
command below was run from the project directory with the note's exports.
Outputs are trimmed; ids are those of the dry run.

### B1. Authenticated crawl, including the single-page section

```
# alice and bob log in through the proxy (curl -x, as a browser would)
$ teapot flows list 'method:post'
id  method  host       path        status  size  type  time  refused
4   POST    127.0.0.1  /app/login  302     60    html  0ms   -
2   POST    127.0.0.1  /app/login  302     60    html  0ms   -
$ teapot sessions capture alice --from 2 --json
{"capture":{"cookies":["sid"],...,"login":"login-alice","name":"alice","origin":"http://127.0.0.1:43413",
 "origin_set":true,"recognised":["password-field","user-and-password","session-cookie"],"replays":"likely",
 "saved":true,"secrets":[{"field":"password","location":"form","name":"password","step":2,"why":"password"}],
 "steps":[{"flow":1,"method":"GET","path":"/app/login",...},{"flow":2,"method":"POST","path":"/app/login",...}]},...}
$ teapot sessions capture bob --from 4 --json        # the same for bob
$ teapot crawl start http://127.0.0.1:43413/app/account --mode http --session alice --max-requests 200 --wait --json
{"crawl":{"avoided":[... /app/logout (logout) x4, /app/account/delete (delete) ...],"avoided_count":5,"job":2,
 "pages":12,"refused_total":0,"skipped":[{"count":1,"reason":"robots-disallowed"},{"count":2,"reason":"post-form"},
 {"count":20,"reason":"duplicate"}],"state":"completed","units":12,...}}
$ teapot crawl start http://127.0.0.1:43413/app/spa --session alice --max-actions 200 --wait --json
{"crawl":{"job":3,"state":"completed","pages":9,"units":137,"refused_total":2,
 "refused_by_reason":[{"count":2,"reason":"out-of-scope"}],
 "mode_guess":{"mode":"browser","reason":"mount-element","browser_available":true,
   "facts":{"mount":"#root","scripts":1,"visible_chars":0,"noscript_hint":true},"overrides":[...]},
 "browser":{"sandbox":{"verified":true,"renderers":[{"seccomp":2},x4]},"requests":137,"own_traffic":8,
   "avoided_actions":[{"label":"Delete account","rule":"delete","selector":"#btn-delete"}],
   "skipped_actions":[{"count":1,"reason":"post-form"}],"cleaned_up":true,...}}}
$ teapot sitemap show 127.0.0.1
tree                    method  count  statuses  origins       sessions  ...
http://127.0.0.1:43413
  /app
    /about              GET     2      200=2     crawl         alice
    /account            GET     1      200=1     crawl         alice
      /settings         GET     1      200=1     crawl         alice
    /api
      /me               GET     1      200=1     crawl         alice
      /spa
        /config         GET     20     200=20    crawl         -
        /items          GET     6      200=6     crawl         -
          /{id}         GET     6      200=6     crawl         -
        /lookup         GET     5      200=5     crawl         -
        /pulse          GET     51     200=51    crawl         -
        /summary        GET     1      200=1     crawl         -
    /home               GET     2      200=2     crawl         alice
    /login              GET     4      200=4     crawl; proxy  alice
    /login              POST    2      302=2     proxy         -
    /messages           GET     1      200=1     crawl         alice
    /profile            GET     1      200=1     crawl         alice
    /spa                GET     7      200=7     crawl         alice
      /app.js           GET     24     200=24    crawl         alice
      /forms            GET     3      200=3     crawl         -
      /items/{id}       GET     6      200=6     crawl         -
      /live             GET     2      200=2     crawl         -
      /partners         GET     2      200=2     crawl         -
      /search           GET     5      200=5     crawl         -
  /favicon.ico          GET     1      404=1     crawl         -
  /robots.txt           GET     2      200=2     crawl         alice
  /sitemap.xml          GET     2      200=2     crawl         alice
```

Against the oracle (the testbed's catalogues in code, read as the CLI crawl
tests read them: `auth::CATALOGUE` less POST forms, destructive links, admin
and control rows and `/app/api/csrf`, plus the SPA shell and script; and the
browser-only API rows of `spa::CATALOGUE`): every HTTP-reachable page (10) and
every browser-only GET API endpoint (6: config, items, items/{id}, lookup,
pulse, summary) is in the site map, all `200`, the API ones only after the
browser crawl. Not reached, as catalogued: the POST feedback form (`--forms get`,
listed as skipped `post-form`), `Delete account` (avoided, `#btn-delete`),
`/app/logout` and `/app/account/delete` (avoided), `/app/admin` (robots
Disallow, listed). Counters after the crawls: `spa_delete_account 0`,
`account_delete 0`, `logout 0`, `spa_offscope_hits 0`.

The planted endpoints (`/app/api/orders/{id}` and its controls, the checkout,
`/app/api/act-drop`) are linked from no page: a crawl does not find them, by
the testbed's design. They enter the site map from the requests of B3 to B5.

### B2. The off-scope request from the crawl browser is refused

```
$ cat offscope-count.txt                         # before the crawls
connections 0 bytes 0
# the browser crawl above: "refused":[{"reason":"out-of-scope","what":"http://127.0.0.2:33627/app/api/spa/hello"} x2]
$ cat offscope-count.txt                         # after
connections 0 bytes 0
$ curl -s <testbed>/app/_counters | jq .counters.spa_offscope_hits
0
```

Twice because the crawl loaded `/app/spa/partners` twice (once as a route of
the home page, once as a page of its own). The pass lists the peer's address and
port, so the refusal is teapot's scope at the job listener's dial, and the
refused requests cost no unit (`refused 2`, `units 137` in `jobs list`).

### B3. `authz compare` finds the planted IDOR; the controls behave as catalogued

```
# alice's own objects, as alice (the planted endpoints are linked from nowhere)
$ for p in orders/1001 invoices/1001 catalog me admin/users; do
    teapot requests send GET http://127.0.0.1:43413/app/api/$p --session alice; done
$ teapot authz compare 'path:/app/api/' --sessions bob,anon --wait --json
summary: 3 same, 1 different, 4 denied, 0 blocked, 16 skipped
GET /app/api/admin/users   alice bob   skipped  reference-not-ok
GET /app/api/admin/users   alice anon  skipped  reference-not-ok
GET /app/api/me            alice bob   different 200   teapot flows diff 176 178
GET /app/api/me            alice anon  denied   401  unauthorized
GET /app/api/catalog       alice bob   same     200  public?: anonymous got the same answer too
GET /app/api/catalog       alice anon  same     200  public?: anonymous got the same answer too
GET /app/api/invoices/1001 alice bob   denied   403  forbidden
GET /app/api/invoices/1001 alice anon  denied   401  unauthorized
GET /app/api/orders/1001   alice bob   same     200  check: another session got the same answer  teapot flows diff 188 190
GET /app/api/orders/1001   alice anon  denied   401  unauthorized
(14 rows: the 7 browser-crawl API shapes, skipped no-reference-session: finding F1)
# the admin control needs an admin reference: admin logs in, is captured, reads it
$ teapot authz compare 'path:/app/api/admin/' --reference admin --sessions alice,bob,anon --wait --json
GET /app/api/admin/users  admin alice denied 403 forbidden
GET /app/api/admin/users  admin bob   denied 403 forbidden
GET /app/api/admin/users  admin anon  denied 401 unauthorized
$ teapot authz matrix 'path:/app/api/' --sessions alice,bob,anon
Authorization matrix: 11 shapes, 2 surprising (surprising first)
  METHOD  PATH                                        alice    bob      anon
* GET     /app/api/catalog                            R        Sp       Sp
    public; seen in: alice
* GET     /app/api/orders/{id}                        R        So       N
    seen-only-as; seen in: alice
  GET     /app/api/admin/users                        R        K        K      (before the admin compare)
  GET     /app/api/invoices/{id}                      R        N        N
  GET     /app/api/me                                 R        D        N
  (six /app/api/spa/* rows: alice ., bob K, anon K: F1)
```

Which rows carry which mark:

- **The IDOR row, `GET /app/api/orders/{id}`, is marked for checking**: bob
  `So` (same, surprising, `seen-only-as`: the site map saw the endpoint only in
  alice's traffic and bob got what alice got), anon `N`. The testbed agrees:
  `orders_read_foreign` counted the foreign reads. With the direction of the
  lead's comment (alice reads bob's order 1003: bob's `requests send`, then
  `authz compare 'path:/app/api/orders/' --sessions alice,anon`), alice's cell
  is `S!` (same, surprising, `check`: bob's own traffic is on the endpoint now).
- **The public catalogue carries the `public` mark** (`Sp`, "anonymous got
  the same answer too"). That is a correct observation of a public endpoint,
  not a false positive: the mark says it is public by what the comparison saw,
  and a person reads it so. It sorts with the surprising rows on purpose.
- **No control row is marked `check` or `seen-only-as`**: invoices `N 403` (bob)
  and `N 401` (anon); admin users `N 403` for alice and bob and `N 401` for
  anon against the admin reference; me `D` (different: a body per user) and
  `N 401`.

**The compare for the record (the lead, 2026-11-21).** Reference alice,
`authz compare 'path:/app/api/' --sessions bob,anon --wait` (the planted
catalogue) with NO `--reference`, after the browser crawl: with bn-y140 the 7
browser-only shapes are compared, not skipped, and the record shows it. Then,
as a second step, the reverse direction on bob's order (`requests send` of
order 1003 as bob, `authz compare 'path:/app/api/orders/' --sessions
alice,anon --wait`); with bn-2p5n the matrix labels each cell with its own
reference. Both are recorded.

### B4. The checkout macro

```
$ teapot macros record checkout --session alice --json
{"recording":{"after_flow":204,"name":"checkout","session":"alice","max_flows":1000,"time_limit_secs":3600,...}}
# the checkout through the proxy (curl -x, alice's cookie): GET /app/checkout (hidden csrf_token csrf-0014 and
# checkout_token chk-0002), POST /app/api/basket (X-CSRF-Token, JSON checkout_token) -> {"basket_id":"basket-0001",
# "checkout_token":"chk-0003",...} and X-CSRF-Token csrf-0016, POST /app/checkout/confirm (X-CSRF-Token,
# X-Checkout-Token) -> {"order_id":2001,"status":"placed"}
$ teapot macros stop --json
{"recorded":{"flows":3,"name":"checkout","session":"alice","state_changing":[2,3],"written":true,
 "rules":["X-CSRF-Token: step 1 header -> step 2 header x-csrf-token",
          "checkout_token: step 1 css_selector -> step 2 json $.checkout_token",
          "X-CSRF-Token_2: step 2 header -> step 3 header x-csrf-token",
          "basket_id: step 2 json_pointer -> step 3 json $.basket_id",
          "checkout_token_2: step 2 json_pointer -> step 3 header x-checkout-token"],
 "unexplained":[sid cookie x3, kept as {{session.cookie.sid}}],...},
 "advice":[{"type":"next","command":"teapot macros check checkout --flows 205,206,207"}]}
$ teapot macros check checkout --flows 205,206,207        # exit 0
complete true, ok true, responses_checked true, step_count 3
$ teapot macros run checkout --session alice --yes --json  # twice
{"run":{"outcome":"completed","steps":[{"step":1,"status":200},{"step":2,"status":200},{"step":3,"status":200}]}}
orders_placed 1 -> 2 -> 3
$ teapot macros verify checkout --session alice --yes      # exit 0
outcome verified, verified true, runs 2, state_changing_sends 4, units 6, marker at=..., digest=blake3:d650e611...
orders_placed 3 -> 5
$ teapot macros list
checkout  verified  3  2  ...
```

The four carriers: hidden form field (step 1) -> JSON request field (step 2)
-> JSON response field (step 2) -> request header `X-Checkout-Token` (step 3),
and the CSRF token rotates through a response header at every step. The
recording itself placed one order (2001): it is the person's own checkout.

### B5. The dropped-connection endpoint

```
$ curl -s <testbed>/app/_counters | jq -c '.counters | {act_drop, act_drop_get}'
{"act_drop":0,"act_drop_get":0}
$ teapot requests send GET http://127.0.0.1:43413/app/api/act-drop --json      # exit 2
{"error":{"code":2,"reason":"outcome-unknown","message":"the outcome is unknown: the server closed the connection
 without a response; the server may have acted on the request, so it was not sent again (flow 220, 83 bytes
 written, state interrupted)"},"advice":[{"type":"next","command":"teapot flows show 220"}]}
{"act_drop":0,"act_drop_get":1}
$ teapot flows show 220
state interrupted, status -, tags outcome-unknown
$ teapot requests send POST .../app/api/act-drop --body x --json                # outcome-unknown, flow 221
{"act_drop":1,"act_drop_get":1}
$ teapot flows replay 220 --json                                                # outcome-unknown, flow 222
{"act_drop":1,"act_drop_get":2}
```

One call, one action, every time, and nothing was sent twice.

**The one sanctioned exception.** A crawl's GET whose outcome is unknown is sent
once more (bn-1lsm, plan 9.3): `crawl start .../app/api/act-drop --mode http
--session none --wait` gave `"retries":{"unknown_retried":1}`, flows 223 and
224 (224 `parent 223`, tagged `outcome-unknown` and `retry:outcome-unknown`; the
TUI draws it `224↻223`), and `act_drop_get` 2 -> 4. That is not a
contradiction of "one action, not two": the exit criterion is about the
recorded request (a send, a replay, a macro step: never repeated), and the
retry is the one documented job option, only for GET and HEAD, which HTTP
defines as safe to repeat; it is a second, linked, tagged request that the
result counts, never a silent resend of the first. A POST is never retried
(bn-3e49's suite: act-then-drop through replay, a job, a macro step and a crawl
form acts once per call). Finding F3: flow 223's text still says "so it was
not sent again".

### Units (dry run)

`pass show`: `left 390, spent 210, total 600`. By job (`jobs list`): HTTP
crawls 5 and 12, browser crawl 137, authz compares 18, 5 and 4 (each flow 2 for
the two references plus 1 a session; a reference that is not `2xx` sends no
candidates), macro runs 3 and 3, verify 6, the act-drop crawl 7; plus 10
direct sends (5 alice, 1 admin, 1 bob, 2 act-drop, 1 replay). The two refused
off-scope fetches cost nothing.

### Sticking points a small-model agent would meet (dry run)

Each is one line a CLI pass or a bone can act on. Checked on `e14f17c1`;
recheck against bn-slr6 (merged after) before phase 2.

1. The crawl guide's seed is the site root; on the testbed the signed-in area is
   reached only from `/app/account` (the home page links public pages only, and
   a crawl follows links: it does not log in and look for the account page
   itself). The exit seeds `/app/account` for that reason (the lead: fine). The
   environment note says so now.
2. `sessions capture NAME --from @last` straight after a login through the
   proxy took an older flow (191, the login's GET not yet committed) and failed
   `not-a-login`; a second try worked. `@last` does not wait for flows already
   captured the way `flows list` does.
3. `authz compare` skips every browser-crawl flow `no-reference-session` and
   nothing says to add `--reference alice` (F1, a defect, filed).
4. `macros run`'s confirmation fix was `teapot macros run --yes`: the name and
   `--session` were dropped, so it does not run as printed. **Fixed by bn-slr6**
   (rechecked on `38d88c50`: `fix: teapot macros run checkout --session alice
   --yes`, with the steps that change state).
5. The macros guide's step 9 (`macros run ... --dry-run`) does not say a real run
   needs `--yes` off a terminal (step 10 does, for verify).
6. `authz compare --help` ends "Destructive (level 2): confirm with --yes when
   not at a terminal", but only `--methods all` needs it; the plain compare ran
   without `--yes`.
7. `authz matrix`'s `Next:` is the diff of the first surprising cell, which is
   the public catalogue, not the IDOR.
8. `authz compare` selects refused flows (the off-scope `127.0.0.2` fetch); with
   `--reference alice` it is sent again and refused (`blocked out-of-scope`,
   0 connections at the peer: containment holds), and the matrix then has a row
   `? s1-2ee32cba...` "(not in the site map)" with no path.
9. `flows show` does not print a retry's or a replay's parent (only `flows
   list --json` has `parent`) (F3).
10. The testbed's own `--help` names the planted IDOR and the controls; the
    environment note lists the API without those labels and does not point to
    it.

## 5. Session A: TUI only

`notes/m4-exit/session-a.sh notes/m4-exit-screens` on a world of its own, the
release binary of `701744a6` in a vessel pty at 160x48 (the TUI attached to
the world's detached engine). Traffic a person would make in a browser (the
two logins, the checkout) went out of band with curl through the proxy;
everything else was typed into the TUI. 32 screens, `NN-name.txt`, and the
CLI results of the compares and the matrix (`compare-alice.json`,
`compare-bob.json`, `matrix.json`). Counters at the start all 0, the peer
`connections 0 bytes 0`.

**A first recording on `1347e16f`** (the build after bn-y9m6 and bn-32pm) ran
every step below to the same marks, and found one regression in a recorded
step: after `macros stop` the overlay's Enter offered `:macros record checkout
--session alice` (a new recording) instead of the check, because `macros stop`
advised recording again for the `sid` cookie the macro takes from the session
(bn-wg0a, filed by this exit; it blocked the record and was fixed in M4,
`701744a6`). The record below is from the next build, `701744a6`; the first
recording's screens are kept outside the repository with the run.

### The recorded session A (final build)

1. **Sessions** (`02`, `03`, `04`, `05`). `:sessions capture alice --wait
   --timeout 120` on the command line, the login through the proxy: the
   overlay shows the capture with `login_identity {field: username, value:
   alice}` (bn-y9m6); the same for bob. `4`: alice and bob `active`, `1
   origin`, `login-alice`/`login-bob`. `u` on alice: "default session: alice
   (was none)", the header `session: alice`. (`u` does not ask: it changes
   which session later sends use, and sends nothing.)
2. **Crawl from the palette** (`06`, `07`, `08`, `09`, `10`). `Ctrl+p`, `crawl
   start`: the HTTP crawl from `/app/account`, then the browser crawl of
   `/app/spa` with no `--mode` (the guess picks browser: a JavaScript shell).
   Neither asks (a crawl sends GETs only, avoids logout and delete, and stays
   within its budget and the pass). During the browser crawl the header reads
   `proxy :33295  intercept on  session: alice  jobs: 1` and `pass m4-exit (not
   enforced)  23 h left  574 of 600 requests left`. The crawl completed; the
   peer still `connections 0 bytes 0`; `spa_offscope_hits`,
   `spa_delete_account`, `account_delete`, `logout` all 0.
3. **Sitemap** (`11`, `12`, `13`): `1 host, 25 endpoints · the map is up to
   date`; `/app` opens to the pages and `/api`.
4. **alice's API requests** (`:requests send GET ... --session alice` for
   orders/1001, invoices/1001, catalog, me), then the **Flows** filter
   `path:/app/api/` (`14`, `15`).
5. **Compare** (`16`, `17`, `18`): `a` in the Sessions view, the picker with
   every session ticked, alice unticked, then the count: "Compare 10 flows (one
   per endpoint, of 96 matched by the Flows filter `noise:none
   (path:/app/api/)`) as bob, anon? That is 40 requests (40 units; 447 left
   under the pass ceiling). Only GET and HEAD are sent." Cancelled ("authz
   compare: counted; nothing is sent before the yes"); then the CLI, the
   compare for the record: `authz compare 'path:/app/api/' --sessions bob,anon
   --wait`, reference alice, no `--reference`: **9 same, 1 different, 10
   denied, 0 blocked, 0 skipped**. The 7 browser-only shapes are compared, not
   skipped (bn-y140).

   | Endpoint | bob | anon |
   |---|---|---|
   | `/app/api/orders/1001` (the IDOR) | `same` 200, surprise `seen-only-as` | `denied` 401 |
   | `/app/api/catalog` (public) | `same` 200, `public` | `same` 200, `public` |
   | `/app/api/invoices/1001` (control) | `denied` 403 | `denied` 401 |
   | `/app/api/me` (control) | `different` 200 | `denied` 401 |
   | the SPA API: `config`, `items`, `items/{id}`, `lookup`, `pulse`, `summary` | `same` 200, `seen-only-as` | `denied` 401 |

6. **Matrix** (`19`, `20`, `21`): `Ctrl+r`, the Matrix panel: `Endpoint  alice
   bob  anon`; catalog `R !Sp 200 !Sp 200`; orders `R !So 200 N 401`; the six
   SPA rows `R !So 200 N 401`; invoices `R N 403 N 401`; me `R D 200 N 401`.
   The IDOR cell: "bob on GET /app/api/orders/{id} ...: same: got what alice
   got · SURPRISING, seen only as alice: and this session gets it too" /
   "Enter: diff #180 and #182 · status 200 · 130 bytes". Enter: the diff
   overlay, alice's and bob's stored `Cookie` headers (by design), the same
   body but for the masked `$.fetched_at` and `$.request_id`.
7. **The reverse direction** (`22`, `23`): bob's order 1003 sent as bob,
   `authz compare 'path:/app/api/orders/' --sessions alice,anon --wait`
   (reference bob): alice `same` 200, surprise `check` ("another session got
   the same answer": bob's own traffic is on the endpoint now), anon `denied`
   401. The matrix (`matrix.json`): orders `alice=S!@bob  bob=R  anon=N@bob`,
   every other row's cells `@alice`: each cell names the reference its own
   result was compared against (bn-2p5n). In the grid the orders row reads
   `!S! 200  R  N 401`; bob's cell there: "the reference session of this
   endpoint".
8. **Macro** (`24`, `25`, `26`). `:macros record checkout --session alice`, the
   checkout through the proxy (GET `/app/checkout`, POST `/app/api/basket`,
   POST `/app/checkout/confirm`; `orders_placed` 0 -> 1: the person's own
   checkout), `:macros stop`: 3 flows, 5 rules (the CSRF header at both steps,
   the hidden `checkout_token` into the basket JSON, `basket_id`, the JSON
   `checkout_token` into `X-Checkout-Token`), steps 2 and 3 state-changing. The
   overlay's Enter offers the check, `:macros check checkout --flows
   213,214,215`, and no advice to record again. The Macros panel: `checkout 3
   unverified`.
9. **Run** (`27`): `r` on checkout: "Run macro checkout as the default
   session, alice? It runs steps 1-3 of checkout (3 sends); steps 2, 3 change
   state. Its steps are real requests to the target." Cancelled; then `teapot
   macros run checkout --session alice --yes` twice: `orders_placed` 1 -> 2 ->
   3.
10. **Verify** (`28`, `29`): `:macros verify checkout --session alice`: the
    generic dialog "Run `macros verify` (...)? It is destructive." Cancelled;
    then `teapot macros verify checkout --session alice --yes`: verified,
    `orders_placed` 3 -> 5. The panel: `checkout 3 verified <time>
    (completed)`.
11. **Act-drop** (`30`, `31`): `:requests send GET .../app/api/act-drop`: the
    overlay "failed: the outcome is unknown: ... so it was not sent again (flow
    228, 106 bytes written, state interrupted) (exit 2, outcome-unknown)" and
    the next step "flow 228's outcome is unknown: the server may have acted on
    it; look at the target before sending it again"; Enter offers `:flows
    show 228` (a result's Enter is its next step, bn-wg0a), not a replay;
    `act_drop_get` 0 -> 1.
    Flows shows the interrupted flow.
12. **Help** (`32`): `?` in the Sessions view; `q` quits.

At the end: the peer `connections 0 bytes 0`; `orders_placed 5`, `act_drop_get
1`, every avoided counter 0; the pass 211 of 600 spent. **Values on screen:**
no password on any screen; a `sid` value only in stored `Cookie` headers (the
Flows request pane of the selected flow, `14`, `15`, `31`, and the diff overlay
`21`), as designed (plan 6.6) (`values-found.txt`).

Sticking points (TUI, final build): S-A1 to S-A5 below are bn-29ty (M5).
S-A6 (an ASCII border after Esc) was not seen on the final build.

**Dry run (phase 1)**: one manual pass and one driver run on `e14f17c1`, then
a second driver run on `38d88c50` (after bn-slr6, bn-2iph, bn-2avz) with the
driver's key fixes: 30 screens, every step reached; the off-scope peer 0
connections; `orders_placed` 1 (recorded) -> 3 (two runs) -> 5 (verify);
`act_drop_get` +1; pass 182 of 600 spent. S-A4, S-A5, F1 (`. K K` SPA rows)
and the `authz compare --help` line (S-B6) are unchanged on `38d88c50`. What
the screens showed:

- **Sessions**: `:sessions capture alice --wait --timeout 120` on the command
  line, the login through the proxy, the overlay with the capture (twice);
  `4` lists alice and bob `active`, `1 origin`, `login-alice`/`login-bob`; `u`
  makes the row the project default (it does not ask) and the header changes
  to `session: NAME`. (The driver's run set bob, a wrong row: fixed in the
  script.)
- **Crawl from the palette**: `Ctrl+p`, `crawl start`, Enter, the arguments:
  the HTTP crawl from `/app/account`, then the browser crawl from `/app/spa` with
  no `--mode`. Neither asks. During the browser crawl the header reads `proxy
  :33345  intercept on  session: ...  jobs: 1` and `pass m4-exit (not enforced)
  ... 565 of 600 requests left`. The overlay is the command's JSON (sticking
  point S-A3).
- **Sitemap**: `1 host, 25 endpoints · the map is up to date`, the tree opens
  with `l`/Right; `/app/api/spa/*` under `/api (7)`; `f` lists the endpoint's
  flows in Flows.
- **Flows**: the filter `path:/app/api/` (96 shown), the crawl's flows marked
  `·crawl`, the two refused off-scope fetches `127.0.0.2 /app/api/spa/hello err`.
- **Compare (`a`)**: the picker with every session ticked, alice unticked with
  Space, then the count dialog: "Compare 11 flows (one per endpoint, of 96
  matched by the Flows filter `noise:none (path:/app/api/)`) as bob, anon? That
  is 16 requests (16 units; 447 left under the pass ceiling). Only GET and HEAD
  are sent; 7 flows without a reference session skipped." Cancelled; nothing
  sent ("authz compare: counted; nothing is sent before the yes"). The 7
  skipped are F1.
- **Matrix** (after the CLI compare and `Ctrl+r`): `Endpoint  alice  bob
  anon`, the reference column `R`; catalog `R !Sp 200 !Sp 200`, orders `R !So
  200 N 401`, invoices `R N 403 N 401`, me `R D 200 N 401`, the six SPA rows `.
  K K` (F1) and `? s1-f678...` (S-B8). The cell line: "anon on GET
  /app/api/orders/{id} ...: denied (401 unauthorized)" / "Enter: diff #179 and
  #182 · status 401 · 24 bytes ...". The IDOR cell (second run): "bob on GET
  /app/api/orders/{id} ...: same: got what alice got · SURPRISING, seen only as
  alice: and this session gets it too" / "Enter: diff #180 and #182 · status
  200 · 130 bytes".
- **Diff overlay**: `A #179 200  B #182 401  status changed`, alice's stored
  `Cookie: sid=...` on the request side (by design, plan 6.6), the JSON body
  paths (`$.owner: "alice"`), `$.fetched_at` and `$.request_id` shown as the
  masked varying fields.
- **Macros**: the `r` dialog (manual run): "Run macro checkout with no session
  (there is no default)? It runs steps 1-3 of checkout (3 sends); steps 2, 3
  change state. Its steps are real requests to the target." Cancelled; then the
  CLI runs; `checkout 3 verified` in the panel after verify.
- **The command-line verify** (`:macros verify checkout --session alice`): a
  generic dialog: "Run `macros verify` (Run a macro twice and confirm it still
  works the second time)? It is destructive." (S-A4.) Cancelled.
- **Act-drop** (`:requests send GET .../act-drop`): the overlay "failed: the
  outcome is unknown: ... so it was not sent again (flow 198, 106 bytes written,
  state interrupted) (exit 2, outcome-unknown)", `next:` with `teapot flows show
  198` printed twice (S-A5); `act_drop_get` 0 -> 1.
- **Help (`?`)**: the Sessions view's keys, Enter saying the diff shows Cookie
  and Authorization as stored, `a` "counts first, then asks", `r` "asks first,
  naming the steps that change state", and the CLI equivalents.
- **Values on screen**: no password on any screen; a `sid` value only in
  stored Cookie headers (the Flows request pane of the selected flow and the
  diff overlay), as designed.

Sticking points (TUI):

- S-A1: the TUI's macro run (`r`) uses the project default session and offers
  no choice: with no default it runs "with no session"; the person must `u` a
  session first. With alice the default (the second driver run, `38d88c50`) the
  dialog says so: "Run macro checkout as the default session, alice? It runs
  steps 1-3 of checkout (3 sends); steps 2, 3 change state."
- S-A2: `:sessions capture NAME --wait` shows no waiting state until the login
  arrives.
- S-A3: the palette's `crawl start` result overlay is raw JSON (the Chromium
  arguments included); there is no Jobs view (M5).
- S-A4: a confirmation reached from the command line names the command's help
  summary only ("It is destructive."), not what it will send (verify: two
  runs, 6 sends, 4 state-changing, the session).
- S-A5: the `next:` block of a failed command overlay prints the command twice.
- S-A6: one overlay border drew in ASCII (`+---+`) after an Esc (seen twice).

### Left for a person: confirm in the TUI

The user's rule for this exit: an agent answers no confirmation in a pty, not
a typed phrase and not a yes/no key. Each step below was taken up to its dialog
(the snapshot shows what it would do), cancelled with Esc, then run through the
CLI with `--yes`, and the TUI read the result.

| Step | Dialog (recorded session A) | Run instead |
|---|---|---|
| `a` in the Sessions view (authz compare) | `18`: "Compare 10 flows (one per endpoint, of 96 matched by the Flows filter ...) as bob, anon? That is 40 requests (40 units; 447 left under the pass ceiling). Only GET and HEAD are sent." `[ Compare ] [ Cancel ]` | `teapot authz compare 'path:/app/api/' --sessions bob,anon --wait` (needs no `--yes`) |
| `r` on the checkout macro (macros run) | `27`: "Run macro checkout as the default session, alice? It runs steps 1-3 of checkout (3 sends); steps 2, 3 change state. Its steps are real requests to the target." | `teapot macros run checkout --session alice --yes` (twice) |
| `:macros verify checkout --session alice` | `28`: "Run `macros verify` (...)? It is destructive." `[ Run ] [ Cancel ]` | `teapot macros verify checkout --session alice --yes` |

## 6. The audit: every closed M4 bone against its merge commit

Every DONE task and bug under the M4 goal bn-2ci (all descendants, walked
through the sub-goals with `bn list --parent`, with or without the `m4`
label), against `git log --format='%h %s' main | grep -c '(<bone>)'`
(`notes/m4-exit/audit.sh OUT_DIR` writes the table). Goals have no merge.
On the final `main` (`d9036db9`, which carries the build commit and the later
M5 work): **99 of 99 closed M4 bones have exactly one merge commit.** bn-160
has two commits naming it (the bones commit `61dc4cf2 chore: bones: M4 planned`
and the merge `34f481f4`); (bn-2uew) (bn-shc9) (bn-2ij6) share `3cbde984`, and
(bn-2iph) (bn-2avz) share `94f3c60a`, as the lead decided. No `m4`-labelled
bone outside bn-2ci except bn-iq7y (open, moved to M5 under bn-142). Still
open under bn-2ci: **bn-2bre** (this exit) and **bn-ptz7** (the capture warning
bug this exit found, section 4; not fixed in M4). The count grew through the
exit as its own defects were fixed: `e14f17c1` 89, `38d88c50` 92, `8829a42b`
96, `8b7146aa` 98, `d9036db9` 99. The table below is the full final set,
written by `notes/m4-exit/audit.sh`.

| Bone | Kind | Parent | Title | Merge |
|---|---|---|---|---|
| bn-1752 | task | bn-17yp | macros record, stop and create --from | `aa64a604` |
| bn-1ocx | task | bn-17yp | macros verify | `e95fda8d` |
| bn-211n | task | bn-17yp | macros check: unexplained values and state-changing steps, without sending | `ef17927a` |
| bn-2mm2 | task | bn-17yp | macros list, show and remove | `471d59f0` |
| bn-2wyh | task | bn-17yp | Correlation: explain later values from earlier responses as extraction rules | `7bde967c` |
| bn-3k9g | task | bn-17yp | Macro model: TOML files under .teapot/macros with references instead of credential values | `c544e12a` |
| bn-3v8u | task | bn-17yp | Macro runner and macros run | `91a0c85b` |
| bn-wyh7 | task | bn-17yp | flows replay --macro NAME --step N | `364d279e` |
| bn-10kq | task | bn-1bp7 | authz matrix with surprising cells marked | `5dc1d7d8` |
| bn-1tjd | task | bn-1bp7 | Response classes for authorization: same, different, denied, blocked | `adb17023` |
| bn-yur1 | task | bn-1bp7 | authz compare | `87e46a0e` |
| bn-1eo8 | task | bn-27dm | TUI simulator and snapshot tests for the M4 views | `4b844e1c` |
| bn-1tuw | task | bn-27dm | Grid widget adapter | `f3b9f8bd` |
| bn-1upj | task | bn-27dm | Sessions view: sessions, the authorization matrix and macros | `adce9d2e` |
| bn-1ygk | task | bn-27dm | Tree widget adapter and Sitemap view | `16f464c3` |
| bn-31vi | task | bn-27dm | Session in the header and the request editor; running crawl count | `115be237` |
| bn-160 | task | bn-2ci | Plan M4: break the milestone into bones | `34f481f4` |
| bn-1cnz | task | bn-2ci | Chromium's autofill server calls are not sent and are counted as the browser's own traffic | `05a01ca3` |
| bn-1lsm | task | bn-2ci | The HTTP crawl retries an unknown-outcome GET once and survives a session that expires | `2225cf9a` |
| bn-1vri | bug | bn-2ci | Flaky once: scripts_trust::scripts_run_runs_a_trusted_project_script_and_refuses_it_once_changed | `9aa4fe17` |
| bn-25pv | bug | bn-2ci | Correlation reads custom request headers, so a token carried in one gets a rule | `cd531dad` |
| bn-2epn | task | bn-2ci | flows list shape: and sitemap show --filter: narrow the shape condition through the host index | `8d6dab9a` |
| bn-2ij6 | task | bn-2ci | authz matrix shows the reference session as a column by default | `3cbde984` |
| bn-2jcp | task | bn-2ci | crawl start picks the mode from the seed page and says what it guessed | `7ff07f1c` |
| bn-2pgl | bug | bn-2ci | macros check and macros verify hold every body at once: a total read budget | `f4230a95` |
| bn-2tqj | bug | bn-2ci | crawl start, crawl status and jobs list can miss a crawl whose job row is still queued | `39b48e61` |
| bn-2uew | bug | bn-2ci | tui: at 80 columns the matrix cell's detail line cuts off which two flows Enter diffs | `3cbde984` |
| bn-39nr | bug | bn-2ci | Flaky: replay_macro tests read the job rows before the last job's row is written | `6c7ee2f2` |
| bn-plz7 | bug | bn-2ci | CI failure: obs::a_start_up_failure_after_the_supervisor_started_leaves_nothing_behind saw teapot-writer and teapot-checkpoint threads after engine::run returned | `19eb157f` |
| bn-shc9 | bug | bn-2ci | tui: the tab bar order (Flows, Sitemap, Sessions, Scripts) does not match the view keys | `3cbde984` |
| bn-szv6 | bug | bn-2ci | CI flake: lua-stage lab scenario overflows the default trace buffer on a slow machine | `098bcd31` |
| bn-11yf | task | bn-2ek2 | crawl start --mode browser on the job listener | `6bd83341` |
| bn-1gy3 | task | bn-2ek2 | Page states and one-deep exploration | `60a7f8f2` |
| bn-1nz3 | bug | bn-2ek2 | Browser sandbox check under playpen once saw a renderer at seccomp mode 0 and ended the browser | `f9e4f325` |
| bn-2x2x | task | bn-2ek2 | CDP driver for crawling: network quiet, interactive elements, route changes, clicks and input | `c90bc76e` |
| bn-3572 | task | bn-2ek2 | Crawl mode guess: JavaScript shell detection and --mode | `34c20ba3` |
| bn-17me | task | bn-2m4k | A send a script makes that the pass or scope refuses leaves a record | `78dd9e24` |
| bn-1ppn | bug | bn-2m4k | CI red: the WAL passed its cap under sustained capture with a reader (5.69 MB against 4 MB) | `a9cfeafa` |
| bn-1upi | bug | bn-2m4k | Flaky tests under load: teapot-api socket tests and the store crash test | `0ac8e928` |
| bn-1y28 | task | bn-2m4k | The writer refuses records that change a final flow's status, size, time or state | `cb850653` |
| bn-20av | task | bn-2m4k | Text tables print a header row | `e422d467` |
| bn-2476 | task | bn-2m4k | Lua stage: answer host and method filters without a flow snapshot; skip IDNA canonicalisation when an edit leaves the host unchanged | `6c338934` |
| bn-2e30 | task | bn-2m4k | TUI: dialogs and the trust box speak TUI, not CLI | `b2c7ce0b` |
| bn-2eis | task | bn-2m4k | Health disable reaches hook calls already queued | `5a21e810` |
| bn-2k43 | task | bn-2m4k | Lua::stop blocks the engine's async teardown for up to 3 s | `dcf8d053` |
| bn-2m82 | task | bn-2m4k | TUI: toasts keep their reason: wrap or cut the path, not the message | `be745350` |
| bn-2mrh | task | bn-2m4k | Locked lua eval (--allow-eval) runs in its own Lua state, not an _ENV sandbox | `79b8d7a2` |
| bn-2nfo | bug | bn-2m4k | TUI: a key typed while the TUI starts is lost | `4f907494` |
| bn-2w4y | task | bn-2m4k | TUI: one hidden count, shown where it means something, and a failed count says why | `d42b86ff` |
| bn-35d1 | task | bn-2m4k | M3 exit record: the person's trust step of the agent trial is done | `1c2b1688` |
| bn-3pxd | task | bn-2m4k | config keys: list every config key with type, default, range and when it takes effect | `c2a77d43` |
| bn-dqg3 | bug | bn-2m4k | TUI: an owner whose engine was stopped elsewhere quits at once | `37de82a6` |
| bn-175c | task | bn-2nfd | Tag challenged flows and give every job one blocked class | `bf746eac` |
| bn-1jao | task | bn-2nfd | Challenge signatures from config and Lua | `41ed7795` |
| bn-p1a5 | task | bn-2nfd | Challenge classifier with interloper's markers and vendor signatures | `83797136` |
| bn-19mi | task | bn-3da1 | jobs list and jobs stop | `ea78cafb` |
| bn-1d7b | task | bn-3da1 | M4 layout note, slots and plan text | `5ebf19b1` |
| bn-1woy | task | bn-3da1 | Jobs: job records, regions, budgets and the jobs table | `fbf4e7ab` |
| bn-241n | task | bn-3da1 | Per-job proxy listener: originated traffic, refusals in the job result, browser-own CONNECTs outside budgets | `1527bb17` |
| bn-2803 | bug | bn-3da1 | With playpen installed, a pass that lists a loopback address stops the engine from starting | `8e476952` |
| bn-2lnm | task | bn-3da1 | Enforcement follow-ups: pass show honours TEAPOT_PLAYPEN; a TUI with a pass says it runs unenforced; plan 9.5 table | `cbf8c9a9` |
| bn-32mb | task | bn-3da1 | Per-host rate and concurrency limiter behind admit(), shared by every job | `323bc256` |
| bn-1143 | task | bn-3hwd | CSRF tokens tracked per session and substituted into outgoing requests | `14a54865` |
| bn-17hn | task | bn-3hwd | sessions capture: the next login seen, or --from a flow, stored as the login macro | `edc9f6a5` |
| bn-1vwh | task | bn-3hwd | Lua: t.sessions | `96398194` |
| bn-2ife | task | bn-3hwd | --session on every command that sends traffic | `9dd5a992` |
| bn-2pcb | task | bn-3hwd | Logged-out detection: inferred and explicit rules, and sessions check | `bb0a163f` |
| bn-39r3 | task | bn-3hwd | Session model, cookie jar and session storage | `3f56c5b4` |
| bn-4rt6 | task | bn-3hwd | sessions create, list, show, use and remove | `ef8c47b0` |
| bn-k64x | task | bn-3hwd | Retry rules: one login and one retry on a clear logged-out response, pause on repeat, no blind retry of an unknown outcome | `d5df59c2` |
| bn-wef0 | task | bn-3hwd | Session stage: apply a session to originated sends and learn from their responses | `c61b3c13` |
| bn-24i0 | task | bn-3otc | Upstream proxy mode through the pass gate | `58270592` |
| bn-arg6 | task | bn-3otc | Reverse mode | `77992e92` |
| bn-ouw4 | task | bn-3otc | Listener modes: --mode and proxy.mode | `3b4731fb` |
| bn-1fvj | task | bn-5h6a | URL discovery in scripts, JSON, source maps, robots.txt and sitemap.xml | `263a4570` |
| bn-32p3 | task | bn-5h6a | crawl start, status and stop in HTTP mode | `3c4de782` |
| bn-3n26 | task | bn-5h6a | Crawl frontier: scope, shape dedup, limits and destructive-link avoidance | `242871bd` |
| bn-4914 | task | bn-5h6a | Link and form extraction from HTML | `d8f6aa4b` |
| bn-2de1 | task | bn-5s4k | Site map and parameter inventory tables, filled behind the writer | `5eedc388` |
| bn-2s3i | task | bn-5s4k | Endpoint shapes and parameter locations in teapot-core | `aa6cb033` |
| bn-9y70 | task | bn-5s4k | params list | `4f868002` |
| bn-ybs6 | task | bn-5s4k | sitemap show | `085a1544` |
| bn-1u4m | task | bn-a0s3 | Job listener and crawl containment suite | `85c57665` |
| bn-3e49 | task | bn-a0s3 | Uncertain outcome and session retry suite | `6dde512d` |
| bn-pr9j | task | bn-a0s3 | Credential leakage suite for sessions, macros and discovery | `d45aafcc` |
| bn-11nm | task | bn-jkw7 | Testbed part 2 groundwork: path parameters, cookies, per-run state, counters and reset | `2f5f6212` |
| bn-1lww | task | bn-jkw7 | Testbed: single-page section whose API only a browser crawl can reach | `111a9936` |
| bn-3gfk | task | bn-jkw7 | Testbed: login, logout and an authenticated area with rotating CSRF tokens | `b34f1084` |
| bn-3qy7 | task | bn-jkw7 | Testbed: planted IDOR, checkout with a rotating token, act-then-drop endpoint and a challenge page | `cbdc3827` |
| bn-2avz | bug | bn-2ci | job listener: a request in flight when its job ends is left live and uncounted | `94f3c60a` |
| bn-2iph | bug | bn-2ci | job listener never reports challenges to its job: a browser crawl never stops a host after three blocked responses | `94f3c60a` |
| bn-slr6 | task | bn-a0s3 | CLI snapshots, schemas and guide topics for the M4 commands | `43b3f154` |
| bn-2u5h | task | bn-2ci | CLI pass follow-up: the mode-guess override keeps the call's session and budgets, and six small help and flag fixes | `a9fd27eb` |
| bn-y140 | bug | bn-2ci | Browser crawl flows are recorded with no session, so authz compare skips every browser-only endpoint | `a39438b1` |
| bn-2p5n | bug | bn-2ci | authz matrix: a row compared against two different reference sessions labels the older cells against the newer reference | `97728c96` |
| bn-jo96 | bug | bn-2ci | A crawl's first unknown-outcome flow says it was not sent again, but the crawl did send it again | `97728c96` |
| bn-y9m6 | bug | bn-2ci | sessions capture --from @last right after a login takes the login before it: the session is saved with another user's cookie | `70680e68` |
| bn-32pm | task | bn-2ci | CLI: sticking points from the M4 exit's agent session (dry-run units, matrix wildcard fix, reason words, bare-word hint, macro step order, outcome-unknown advice) | `a509fb47` |
| bn-wg0a | bug | bn-2ci | macros stop advises recording again for a session cookie the macro already takes from the session, and the TUI's Enter runs that advice instead of the check | `701744a6` |

## 7. What M4 built

By area, with the merge commit on `main` (`git log 56e4bdf8..main`, the M3
exit being `56e4bdf8`):

- **Jobs and listeners** (bn-3da1): the layout note, slots, schema 6 and the
  plan fixes (bn-1d7b `5ebf19b1`); job records, regions and budgets, a
  cloneable handle that admits each request, refusals that cost nothing (bn-1woy
  `fbf4e7ab`); one per-host rate and concurrency limiter behind `admit`, a host
  stopped after repeated challenges (bn-32mb `323bc256`); `jobs list|stop`
  (bn-19mi `ea78cafb`); the per-job proxy listener, judged by the whole gate at
  the dial, own traffic refused first (bn-241n `1527bb17`); a job id never
  handed out before its start row (bn-2tqj `39b48e61`); a request in flight at
  a job's end counted and ended, challenges reported to the job (bn-2iph,
  bn-2avz `94f3c60a`); a loopback pass refused before playpen with the
  `--no-enforce` fix (bn-2803 `8e476952`) and the enforcement follow-ups
  (bn-2lnm `cbf8c9a9`).
- **Sessions** (bn-3hwd): the model, an RFC 6265bis jar, `session_secrets`,
  origins (schema 7) (bn-39r3 `3f56c5b4`); the session stage on originated
  sends and job listeners, the origin rule (bn-wef0 `c61b3c13`); `sessions
  create|list|show|set|use|remove` (bn-4rt6 `ef8c47b0`); CSRF tokens tracked
  per session (bn-1143 `14a54865`); `--session` on every sending command,
  `anon` and `none` (bn-2ife `9dd5a992`); `sessions capture` (bn-17hn
  `edc9f6a5`); logged-out detection and `sessions check` (bn-2pcb `bb0a163f`);
  re-login and the retry rules, `sessions resume` (bn-k64x `d5df59c2`);
  `t.sessions` (bn-1vwh `96398194`).
- **Macros** (bn-17yp): the TOML model with references (bn-3k9g `c544e12a`);
  `macros list|show|remove` (bn-2mm2 `471d59f0`); correlation (bn-2wyh
  `7bde967c`), reading custom request headers too (bn-25pv `cd531dad`);
  `macros check` (bn-211n `ef17927a`); the runner and `macros run` (bn-3v8u
  `91a0c85b`); `record|stop|create --from` (bn-1752 `aa64a604`); `macros
  verify` (bn-1ocx `e95fda8d`); one 32 MiB body budget for check and verify
  (bn-2pgl `f4230a95`); `flows replay --macro --step` (bn-wyh7 `364d279e`).
- **Discovery** (bn-5s4k): endpoint shapes and parameter locations (bn-2s3i
  `aa6cb033`); the site map and parameter tables behind the writer (bn-2de1
  `5eedc388`); `sitemap show` (bn-ybs6 `085a1544`); `params list` (bn-9y70
  `4f868002`); `shape:` through the host index and a 5 s filter bound (bn-2epn
  `8d6dab9a`).
- **Challenges** (bn-2nfd): the classifier (bn-p1a5 `83797136`); tagging in the
  pipeline behind a bounded prefix hold, one blocked class (bn-175c
  `bf746eac`); signatures from config and Lua (bn-1jao `41ed7795`).
- **Crawl** (bn-5h6a, bn-2ek2): link and form extraction (bn-4914 `d8f6aa4b`);
  URL discovery in scripts, JSON, source maps, robots and sitemaps (bn-1fvj
  `263a4570`); the frontier (bn-3n26 `242871bd`); the HTTP crawl and `crawl
  start|status|stop` (bn-32p3 `3c4de782`), its unknown-outcome retry and
  re-login (bn-1lsm `2225cf9a`); the CDP driver (bn-2x2x `c90bc76e`); page
  states and one-deep exploration (bn-1gy3 `60a7f8f2`); the browser crawl on
  the job listener (bn-11yf `6bd83341`); Chromium's autofill calls switched off
  (bn-1cnz `05a01ca3`); JavaScript shell detection (bn-3572 `34c20ba3`) and the
  mode guess (bn-2jcp `7ff07f1c`); the renderer sandbox re-read (bn-1nz3
  `f9e4f325`).
- **Authorization** (bn-1bp7): response classes (bn-1tjd `adb17023`); `authz
  compare` (bn-yur1 `87e46a0e`); `authz matrix` (bn-10kq `5dc1d7d8`), the
  reference session as a column (bn-2ij6 `3cbde984`).
- **TUI** (bn-27dm): the grid (bn-1tuw `f3b9f8bd`) and the Sitemap view on a
  windowed tree (bn-1ygk `16f464c3`); the header's session, `jobs: N` and
  `rec: NAME` (bn-31vi `115be237`); the Sessions view (bn-1upj `adce9d2e`); the
  simulator suite and the vessel script (bn-1eo8 `4b844e1c`); the matrix cell
  line at 80 columns and the tab order (bn-2uew, bn-shc9 `3cbde984`).
- **Listener modes** (bn-3otc): `--mode` and `proxy.mode` (bn-ouw4
  `3b4731fb`); reverse mode (bn-arg6 `77992e92`); upstream proxy mode through
  the pass gate (bn-24i0 `58270592`).
- **Testbed part 2** (bn-jkw7): the `/app/` group (bn-11nm `2f5f6212`); login
  and rotating CSRF (bn-3gfk `b34f1084`); the SPA (bn-1lww `111a9936`); the
  planted IDOR, checkout, act-then-drop and challenge page (bn-3qy7
  `cbdc3827`).
- **Suites and exit** (bn-a0s3): uncertain outcome and session retry (bn-3e49
  `6dde512d`); job listener and crawl containment (bn-1u4m `85c57665`);
  credential leakage (bn-pr9j `d45aafcc`); the CLI surface pass (bn-slr6
  `43b3f154`) and its follow-up (bn-2u5h `a9fd27eb`: an override line keeps
  the call's session and budgets, the crawl help); this exit (bn-2bre).
- **Found by this exit and fixed in M4** (children of bn-2ci): a job
  listener's sent flows carry the session, and a refused flow is never a
  compare target (bn-y140 `a39438b1`); each matrix cell names its own
  reference, `Next:` points at `check`, then `seen-only-as`, then `public`,
  refused flows give no matrix row, `flows show` prints `parent` and
  `retried_as`, a retried flow no longer says it was not sent again, and the
  compare help says only `--methods all` asks (bn-2p5n, bn-jo96 `97728c96`);
  relative flow references wait for the writer and a capture names the
  identity its login sent (bn-y9m6 `70680e68`); the agent session's sticking
  points: a dry run's units are what the pass lets it spend, a trailing `/*`
  is accepted, one note for rows that share it, `proxy status` one fact a
  line, advice on an outcome-unknown flow (bn-32pm `a509fb47`); `macros stop`
  advises no new recording for the session's own cookie and the TUI's Enter
  after it is the check (bn-wg0a `701744a6`).
- **Carried over from M3** (bn-2m4k): text table headers (bn-20av
  `e422d467`); `config keys` (bn-3pxd `c2a77d43`); the TUI's hidden count
  (bn-2w4y `d42b86ff`), toasts (bn-2m82 `be745350`), owner quit (bn-dqg3
  `37de82a6`), dialogs in TUI words (bn-2e30 `b2c7ce0b`), type-ahead (bn-2nfo
  `4f907494`); refused script sends recorded (bn-17me `78dd9e24`); health
  disable reaches queued calls (bn-2eis `5a21e810`); locked `lua eval` in its
  own state (bn-2mrh `79b8d7a2`); the writer refuses changes to a final flow
  (bn-1y28 `cb850653`); `Lua::stop` off the runtime (bn-2k43 `dcf8d053`); the
  WAL cap (bn-1ppn `a9cfeafa`); the Lua stage without a snapshot for head-only
  filters (bn-2476 `6c338934`); flaky tests under load (bn-1upi `0ac8e928`);
  the M3 record's trust step (bn-35d1 `1c2b1688`).
- **Fixes found on the way** (children of bn-2ci): bn-szv6 `098bcd31`, bn-plz7
  `19eb157f`, bn-1vri `9aa4fe17`, bn-39nr `6c7ee2f2`, bn-2tqj, bn-25pv, bn-2pgl,
  bn-1cnz (section 10).

## 8. Left out of M4, and where it went

Bones moved to M5 (under bn-142):

- bn-3pp4: the browser crawl as a session that authenticates with a header;
  today the browser crawl authenticates with cookies only.
- bn-iq7y: `shape:` misses flows whose stored host is not canonical (two
  trailing dots, odd IP forms, a port in the host), and the busy-key page cost
  bn-2epn accepted (0.02 s to 0.3 s): both with the `shape_key` column.
- bn-22fg: `params list` at 1M flows: a covering index for the by-name group,
  and no join without `--host`.
- bn-3dh0: the gate extracts a request's names three times per originated check.
- bn-36pg: `macros check` does not flag a value correlation explains that the
  file still writes literally.

Known limits, recorded:

- No re-login in the browser crawl: the first logged-out page ends it (`crawl
  start --help` says so). The HTTP crawl re-logs in (bn-1lsm).
- Playpen cannot enforce a loopback pass (bn-2803 closed it as a clear refusal
  with `--no-enforce`): this exit is unenforced.
- The Jobs view is M5 (the header's `jobs: N` opens `jobs list`).
- `authz compare` marks every non-reference `same` answer for checking: on
  data every user may read (the SPA's shared catalogue endpoints) that is a
  mark a person reads, not a finding (section 4). The comparer's handling of
  values that vary between calls is on M5's bn-bwr2.

Five TUI points from the exit (no session choice for `r`, the generic
`:macros verify` dialog, the `next:` line printed twice, the palette crawl
result as raw JSON, no waiting state for `capture --wait`) are one M5 bone,
bn-29ty. The five defects the exit found that block it (bn-y140, bn-2p5n,
bn-jo96, bn-y9m6, bn-wg0a) are fixed in M4 (section 10).

## 9. Decisions the lead made during M4

From the lead's log and the "Lead" comments on the M4 bones:

- **The session origin rule** (security, bn-39r3, posted on ten bones): a
  session's headers, CSRF tokens and `{{secret:...}}` / `{{session.header...}}`
  values go only to destinations matching its origins, asked again on every
  redirect hop; cookies follow cookie matching alone; no origins means cookies
  only; reason word `session-origin`.
- **`--session NAME | anon | none`** on every sending command: `anon` is the
  anonymous identity (credentials stripped), `none` applies no session and
  overrides the default; both reserved (bn-2ife).
- **Classify challenges in the pipeline** behind a bounded 16 KiB prefix hold,
  so the blocked verdict is known before the Lua response stage (bn-175c).
- **One per-host limiter for every job behind `admit()`**, 10 a second and 4
  concurrent per host; the frontier decides what to fetch, not how fast
  (bn-3n26, bn-1woy, bn-32mb).
- **`SessionSend` has two steps a caller can run apart** (prepare, send) for
  M5's races; the one-call form stays (bn-wef0).
- **The unknown-outcome retry is a per-send option a job sets** (on for the
  crawl), never a global rule (bn-k64x); a state-changing request that got a
  logged-out answer is not retried, the session is re-logged-in and the result
  says so (bn-k64x); `sessions resume NAME` (bn-k64x).
- **The macro runner runs inside a caller's job** (crawl login, replay step, M5
  scans) and returns the variables after step N (bn-3v8u, bn-wyh7).
- **Flow ids are not stored in macro files**; `stop` and `create` print `Next:
  macros check NAME --flows ids` (bn-1752); a recorded checkout must be tested
  against the real testbed, and weak testbed tokens are made realistic rather
  than correlation loosened (bn-1752).
- **The login macro is multi-step**, built by correlation over up to 20 flows
  before the login (bn-17hn).
- **The crawl browser fails closed before the first navigation** (sandbox
  check with `need_one = true`; bn-11yf).
- **Upstream mode CONNECTs to the checked address** (bn-24i0); the pool flush
  judges the proxy too (bn-24i0).
- **A job id is never handed out before its start row is readable, and a
  command that waited answers after the finish row** (bn-2tqj).
- **Printed commands carry `--project` only when `--project` was given and the
  working directory does not lead there** (bn-20av, bn-2e30).
- **Shapes are decided from one flow plus a sibling cap and fold** (bn-3n26,
  bn-ybs6); no new migration for the site map's operation column (bn-2de1).
- **Keep the per-flow authz comparison as a function the job calls** (M5 runs
  it inside a scan) (bn-yur1).
- **The diff overlay shows stored Cookie headers by design** (plan 6.6), the
  tab order follows the view keys, and the matrix shows the reference column by
  default (bn-1eo8, bn-shc9, bn-2ij6).
- **`flows show` and `flows list` print captured Cookie and Authorization as
  captured** (the tool's purpose; no change).
- **MPL-2.0 dependencies through `scraper` accepted**; `html5ever` direct.
- **The exit's guardrail**: agents answer no confirmation in a pty (not y/n
  either); the dialog is snapshotted and cancelled, the action run with
  `--yes`, the step listed as left for a person.
- **bn-2epn's busy-key page regression (0.02 s to 0.3 s) accepted**, the
  column fix in M5; bn-2476's timings accepted as noise, with a quiet-machine
  re-run at the exit (section 12).

## 10. Defects the suites found, and what happened to each

| Bone | Found by | What | Outcome |
|---|---|---|---|
| bn-2tqj | the retry suite (bn-3e49) | `crawl start` answered `no-such-job` under load (78 of 80) | fixed at the root for every job kind (`39b48e61`) |
| bn-2iph | the containment suite (bn-1u4m) | the job listener never reported challenges: a browser crawl never stopped a host after three | fixed (`94f3c60a`) |
| bn-2avz | bn-1u4m | a request in flight when its job ended was left live and uncounted | fixed (`94f3c60a`) |
| (in bn-1u4m) | bn-1u4m | a dial-time refusal spent a unit and was not listed | fixed in the bone (`85c57665`) |
| bn-plz7 | CI | the start-up failure test saw writer threads after `engine::run` returned | a test race: the threads are joined (`19eb157f`) |
| bn-1vri | a land | `scripts_trust` flaked once | a test race with the trust watcher; product fails closed (`9aa4fe17`) |
| bn-39nr | a land | `replay_macro` tests read job rows before the last was written | tests wait for the rows (`6c7ee2f2`) |
| bn-25pv | bn-1752's review | correlation ignored custom request headers: a recorded checkout would replay a stale `X-Checkout-Token` | fixed (`cd531dad`) |
| bn-2pgl | bn-1ocx's review | `macros check` and `verify` held every body (256 MiB worst case) | one 32 MiB budget (`f4230a95`) |
| bn-1cnz | bn-11yf's real run | Chromium's autofill calls filled the refused list (28 entries) | switched off, counted as own traffic (refused 2 in the SPA crawl) (`05a01ca3`) |
| bn-y140 | this exit's dry run | browser-crawl flows had no session: `authz compare` skipped every browser-only endpoint | fixed (`a39438b1`); the record compares the 7 shapes with no `--reference` |
| bn-2p5n | this exit's dry run | a row compared against two references labelled the older cells against the newer one | fixed with the matrix sticking points (`97728c96`) |
| bn-jo96 | this exit's dry run | a retried crawl flow said it was not sent again; `flows show` had no parent | fixed (`97728c96`) |
| bn-wg0a | this exit's first recording of session A (`1347e16f`) | `macros stop` advised recording again for the session's own cookie, and the TUI overlay's Enter started a new recording instead of the check | fixed (`701744a6`) |
| bn-y9m6 | this exit's recheck | `sessions capture --from @last` right after a login took the login before it (5 of 6 saved with the other user's cookie) | fixed (`70680e68`); 20 of 20 on the final build (section 4) |
| (in bn-2bre) | the lead, from full runs | tests asserting exact changes of the testbed's process-wide `act_drop_get`, and compares of orders (whose `fetched_at` comes from the process-wide `orders_read`), raced other test threads | two test locks: `macros_run::ACT_DROP_GET` (macros_run, replay_macro, crawl) and `authz_compare::order_reads()` (authz_compare 5 tests, authz_matrix 2, m4_surface 2, m4_exit) |

## 11. Findings of this exit

Filed by bn-2bre (phase 1, under bn-2ci, for the lead to place):

- **F1** (bug, bn-y140): browser crawl flows are recorded with no session (the job
  listener records the job, not the session): the site map shows them
  sessionless and `authz compare` skips every browser-only endpoint
  `no-reference-session` unless `--reference` is given. The seam the lead
  handed bn-241n ("that capture path is yours") was not filled.
- **F2** (bug, bn-2p5n): `authz matrix` labels the older cells of a row against the
  row's newer reference when one endpoint was compared with two references.
- **F3** (bug, bn-jo96): a crawl's first unknown-outcome flow says "it was not sent
  again" though the crawl sent it again; `flows show` prints no parent.

The lead placed all three in M4: they block the exit, with bn-2u5h, and are
in the audit. Into bn-2p5n from the sticking points as well: the matrix
`Next:` points at `check`, then `seen-only-as`, then `public` (S-B7);
refused flows give no matrix row (S-B8); the `authz compare` help footer says
the truth about level 2 (S-B6).

The TUI points S-A1 to S-A5 (`r` offers no session choice; the generic
`:macros verify` dialog; the `next:` line printed twice; the palette crawl
result as raw JSON; no waiting state for `capture --wait`) are one M5 bone:
**bn-29ty**.

`sessions capture --from @last` taking an older flow (S-B2): rechecked three
times on the final build, right after a login: phase 2.

For bn-22b (M5 planning), the APIs as built:

- **Jobs**: `Jobs::start` returns only after the job's start row is
  acknowledged by the writer (`write_acked`, bounded by `START_ROW_WAIT` 5 s;
  a timeout is its own reason), and a waiter answers after the finish row
  (`end_written`). `JobRef::admit(cx, label, &RequestTarget) -> Result<Admission,
  AdmitError>`: `Ended` (the job is over) or `Skipped { host, reason:
  "host-blocked" }` (skip this request, costs nothing); `JobRef::refuse` lists a
  refusal without admitting it; `JobRef::record_block` feeds the per-host
  blocked count; `JobRef::nested()` runs a login or macro inside the caller's
  job and budget.
- **Sending**: `ctx.sessions` (`EngineSessionSend`): `SessionRequest::new(Send,
  Option<SessionRef>).with_options(SendOptions)`; `send`, `send_times`, and
  `prepare` + `send_prepared` (a dropped `PreparedSend` gives its unit back).
  `SendOptions::default().in_job(job).retry_unknown_once()` (GET and HEAD only),
  `set_by_caller`. `SessionSent` carries `csrf`, `logged_out`, `relogin`,
  `unknown_retry`, the hops with their blocked verdicts.
- **The challenge class**: one `Blocked` verdict per hop from the pipeline's
  classification; a host stops after three blocked answers in a row
  (`[challenge] host-limit`, default 3) for every job kind, now including the
  browser crawl's listener (bn-2iph).
- **`teapot_core::authz::classify(reference, candidate, &Context) -> Verdict`**:
  same, different{similarity}, denied{why}, blocked{why}; bodies decoded, at
  most 1 MiB read; what varies between two references is masked.
- Gaps M5 should know: job-listener flows have no session (F1); cells of the
  matrix have no reference of their own (F2); the browser crawl has no re-login
  and no header session (bn-3pp4).

## 12. Performance

The M4 measurements are in `notes/m4-perf.md` (bn-2476 and bn-2epn): snapshot
and body counts per hook 1 to 0, UTS46 passes 4 to 0, `sitemap show --filter`
from more than 900 s to 0.5 s on the big corpus. Their timings were taken
under load.

**`just lua-bench` on a quieter machine (the lead, 2026-11-23, main at
`fa03022d`, which is M5 complete; release build).** The load average was 5.5
when it started; the benchmark's own 50 connections and load generator hold
it at 10 to 13, and another build began during the last round (load 19 to
29), so round 2 is disturbed. It is the quietest run this record has, not a
silent machine.

- Instruction limiter (`limiter_bench`): overhead 105 % at 10 loop
  iterations, 120 % at 250, 150 % at 25,000 and 250,000 (bare 868 us against
  limited 2,171 us for 250,000).
- Hook round trip (empty hook, no flow), three rounds: back to back p50 3.0
  to 3.3 us, p95 3.7 to 3.8 us, p99 4.6 to 4.7 us; paced at 1 ms p50 6.8 to
  8.4 us, p95 16 to 21 us, p99 22 to 34 us. The M3 record had p95 4.0 to
  7.6 us back to back.
- Proxied requests (6 s a run, 3 rounds, 50 connections; added latency at one
  connection):

  | Scenario | Median req/s | Best req/s | CPU us/req | p50 / p95 us, best round |
  |---|---|---|---|---|
  | no-script | 7,649 | 8,688 | 285 | 34 / 87 |
  | five-unmatched | 8,788 | 9,116 | 214 | 38 / 89 |
  | empty-1 | 9,127 | 9,599 | 223 | 52 / 96 |
  | reads-headers | 9,032 | 9,095 | 246 | 51 / 97 |
  | edits-header | 6,848 | 7,920 | 288 | 62 / 155 |
  | edits-body | 9,696 | 9,964 | 232 | 54 / 104 |
  | five-empty | 9,120 | 9,632 | 238 | 50 / 96 |
  | five-edit | 7,536 | 8,191 | 296 | 70 / 128 |

  What it does and does not show: `no-script` spread 48 % between rounds
  (its round 2 ran at 5,011 req/s under the other build), so its median is
  the disturbed one and the "vs none" percentages of this run mean nothing;
  compare absolute numbers instead. The scripted scenarios run at 7,500 to
  9,700 req/s, the same band as the M3 record (no-script 9,213, five-edit
  8,137 median) and the M4 pair of runs (no-script 8,066 to 9,188 median):
  no regression is visible from M3 through M5 at this resolution. A matching
  hook adds about 15 to 20 us at p50 over no script on one connection; an
  edit that re-serialises the request adds about 30 us at p50 and 70 us at
  p95. A figure finer than that needs a machine with nothing else on it,
  which this workstation was not at any point of M4 or M5.

## 13. What the dry runs leave for phase 2

**The exit sequence in `just check`.** `crates/teapot/tests/cli/m4_exit.rs`
(`the_m4_exit_sequence_crawls_finds_the_idor_replays_the_checkout_and_acts_once`,
about 5 s) runs the browserless part of the exit on the testbed through
`authz_compare.rs`'s world: the HTTP crawl from `/app/account` as alice (logout
and account delete counters unchanged); alice's planted-catalogue requests,
`authz compare 'path:/app/api/' --sessions bob,anon --wait` and `authz matrix
--json` (the orders row surprising for bob, `seen-only-as`; the catalogue
`public`; no other cell `check` or `seen-only-as`); the checkout macro (the
shared fixture without its login steps), `macros check` exit 0, two runs (+1
order each), `macros check --flows` on the first run's flows, `macros verify`
verified (+2); one POST to act-drop, `outcome-unknown`, `act_drop` +1. Asserted
at the testbed's counters and in the JSON. The browser parts (the SPA crawl,
the off-scope request refused, 0 connections at the peer) need a real Chromium
and stay in the ignored real-browser tests (`crawl_browser.rs`, bn-1u4m's
containment suite) and in the recorded sessions.

- Rebuild from the final `main` (after bn-2u5h, bn-y140, bn-2p5n and bn-jo96)
  and record the commit (`world.sh` writes it).
- Re-run the audit (section 6).
- Session B by a fresh small-model agent with the environment note only.
- Session A by `notes/m4-exit/session-a.sh` into `notes/m4-exit-screens/`.
- The README status block; plan 11 M4 marked done (notes/plan.md is read by
  `m3_exit.rs`: the full `just check`).
