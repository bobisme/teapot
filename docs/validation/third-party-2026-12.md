# Third-party validation, December 2026

This note measures teapot's crawler, session capture, scanner and authz
compare on three deliberately vulnerable applications that teapot was not
written against: OWASP Juice Shop, DVWA and VAmPI. Until this run, every
detection claim rested on `crates/teapot-testbed`. Bone: bn-2n5z.

Short answer: the claimed checks find the textbook PHP cases (DVWA: 8 of
9). They find 4 of 11 on a Node SPA (Juice Shop) and 2 of 3 on a Flask API
(VAmPI). Every active-check miss is payload shape, input grammar, an error
signature or a second-order answer, not a missing class: the SQL checks
missed both SQLite targets' error text and Juice Shop's LIKE context, and
skip any value with an `@`. The crawler does not reach a single-page app's
API, and it changes state through GET links. Eight teapot bugs came up. Two
matter most: a second scan over the same filter finds nothing, and a scan
that crashed Juice Shop went on and reported `completed`.

## Setup

| Item | Value |
| --- | --- |
| teapot | 0.1.0, release build of `9bd71231` (`target/release/teapot`, impersonate on) |
| Host | Linux 7.3.6 x86_64, podman 6.2.1 (rootless, pasta networking) |
| Browser | Chrome for Testing 147.0.7727.15 (Playwright build 1217), on `PATH` as `chromium` |
| Juice Shop | `docker.io/bkimminich/juice-shop@sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f`, app version 20.5.0 |
| DVWA | `docker.io/vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`, version 1.10, security level low, PHPIDS off |
| VAmPI | `docker.io/erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12` (image of 2026-04-07), `vulnerable=1` |

Each container is published on 127.0.0.1 only (ports 13000, 13080, 13050).
Each application has its own teapot project and engine, started with
`proxy start -d --no-enforce --listen 127.0.0.1:0`. Playpen cannot enforce a
loopback pass (bn-2803), so the engines ran unenforced with no pass. HOME and
the XDG directories pointed at a private directory.

The run is repeatable with `scripts/third-party-validation.sh` (not in
`just check`). It takes about 1.5 hours and needs podman, curl and jq. Set
`CHROME` to a Chrome for Testing binary for the browser crawl.

## Method

For each application:

1. `scope add 127.0.0.1:<port>`, then `crawl start --mode http`, and for
   Juice Shop also `crawl start --mode browser` (anonymous and as a session).
2. Log in through the proxy with curl, then `sessions capture <user> --from
   <login flow>` for two users, and `sessions check --save` or
   `sessions set --logged-out` for the logged-out rule.
3. Browse the main forms through the proxy with the values a tester types
   (for example `id=1`, `ip=127.0.0.1`), because the crawl fills forms with
   dummy values and does not post. The script lists every request.
4. `scan start <filter> --session <user> --wait --yes` (standard profile,
   GET and HEAD only), then the same with `--methods all`.
5. `authz compare <filter> --reference <user1> --sessions <user2>,anon --wait`.
6. `findings export --state all`, then each finding checked by hand against
   the evidence flow and the application.

The expected list is the application's own: Juice Shop's challenge list,
DVWA's modules, VAmPI's README. Only classes that teapot claims (the bundled
checks in `crates/teapot-lua/bundled/` and `authz.idor`) are scored. An
entry is N/A when the issue is outside every claimed class (DOM XSS, stored
XSS, NoSQL injection, mass assignment, upload, brute force and so on).

## Summary

| Application | Claimed-class issues expected | Found | Missed | False positives (findings) | Requests (crawl + scans + compare) |
| --- | --- | --- | --- | --- | --- |
| DVWA (low) | 9 | 8 | 1 | 2 kinds (3 findings) | 40 + 11,405 + 156 |
| Juice Shop | 11 | 4 | 7 | 2 kinds (10 findings), 1 compare cell | 2,402 + 24,849 + 211 |
| VAmPI | 3 | 2 | 1 | 0 | 3 + 2,922 + 62 |

"Found" for an authorization issue means `authz compare` marked the cell
for review (`same`, with `check` or `seen-only-as`). It never makes a
finding; a person has to read the diff.

## DVWA (security level low)

### Crawl and sessions

- The HTTP crawl as gordonb sent 40 requests in 3 s. It reached all 14
  module pages, `phpinfo.php`, `about.php` and the instructions. It filled
  the GET forms (sqli, sqli_blind, xss_r, brute, csrf) with dummy values and
  did not post the POST forms (exec, xss_s, upload, captcha, csp, weak_id,
  javascript), as `[crawl] forms = get` says.
- The crawl requested `security.php?phpids=on`, which turns DVWA's PHPIDS
  filter on, and submitted the CSRF page's GET form, which changed gordonb's
  password to `Teapot-dummy-1`. Both are state changes through GET. The
  crawl's logout and reset rules did not catch them. The script undoes both
  before scanning.
- `sessions capture` worked for gordonb and pablo: the login macro fetches
  `login.php` first and carries `user_token`. It refused admin (bug 1).
- `sessions check --save` proposed no rule (bug 2). The rule was set by hand:
  `status:3xx and res.header:location=login.php`.

### Scans

| Scan | Endpoints | Requests | Wall time | New findings |
| --- | --- | --- | --- | --- |
| standard, GET only | 29 | 5,297 | 530 s | 45 (5 active classes) |
| standard, `--methods all` | 33 | 6,108 | 624 s | 4 more |
| authz compare gordonb vs pablo, anon | 40 shapes (29 in the script run) | 156 (114) | 15 s | no findings (rows only) |

The scans left out `security.php`, the CSRF page, `ids_log.php`,
`setup.php`, `login.php` and `logout.php`: they change state when requested.

### Per module

| Module | Class | Result | Notes |
| --- | --- | --- | --- |
| SQL Injection (`id`, string context) | sqli | found | `sqli.error`, MySQL signature, GET scan. |
| SQL Injection (Blind) (`id`) | sqli | found | `sqli.boolean`, GET scan. `sqli.time` would miss it (gap G3). |
| Brute Force (`username`) | sqli | found | `sqli.error`. A real issue: DVWA low puts `username` into the query unescaped. |
| Command Injection (`ip`, POST) | cmdi | found | `cmdi.time`, `--methods all` only (POST form). |
| File Inclusion (`page`) | traversal | found | Only by the `absolute` variant `/etc/passwd`. `../../etc/passwd` is two levels; DVWA needs five (gap G6). |
| XSS (Reflected) (`name`) | xss | found | `xss.reflected` in HTML text, GET scan. |
| XSS (Stored) (`txtName`, `mtxMessage`) | xss (stored) | found as reflected | `--methods all`: the POST answer shows the guestbook with the payload. Not a claimed class; counted as a bonus, not in the totals. |
| CSP Bypass (`include`, POST) | xss | found | `xss.reflected` in a URL attribute, proof `javascript:` in `<script src>`. The parameter is injectable, but a `javascript:` URL in `script src` does not run (gap G9). |
| CSRF (GET form, no token) | csrf | missed | `csrf.form-no-token` judges POST forms only. It flagged the six POST forms correctly. |
| XSS (DOM), File Upload, Insecure CAPTCHA, Weak Session IDs, JavaScript | - | N/A | Not claimed classes. |
| `phpinfo.php`, `/server-status` | exposed | found | `exposed.files`, 14 findings for 2 files: each of 7 root endpoints asks again (bn-1455 limit). |
| Cookies, headers, server banner | passive | found | PHPSESSID and `security` have no HttpOnly, SameSite or Secure; no CSP, framing, nosniff headers; `Server: Apache/2.4.25`. All true. |
| IDOR | authz | N/A | DVWA has no per-user data. |

Expected in claimed classes: sqli x3, cmdi, traversal, xss reflected x2
(xss_r, csp), csrf, exposed files = 9. Found 8.

### False positives (checked by hand)

| Finding | Why it is false |
| --- | --- |
| `host.header` on `/phpinfo.php` (tentative) | phpinfo prints every request header in its variable table. `X-Forwarded-Host` comes back as text, not in a URL the server builds. |
| `disclosure.internal-ip` on `/vulnerabilities/fi/` and `/ids_log.php` | The address is the client's own ("Your IP address is", the IDS log's `IP:`). Under rootless podman with pasta, the client is the host's LAN address 172.16.0.35. On `phpinfo.php` the same address is also `SERVER_ADDR`, so that one is true. |
| `xss.reflected` on CSP Bypass | Counted as found above, but its proof payload would not run. |

### authz compare

In the script run (filter without scan and minimise flows) the compare sent
114 requests for 29 shapes. pablo got the same answer as gordonb on 28: 23
marked `seen-only-as`, 5 `public`. Every one is a shared module page; DVWA
has no per-user data. anon was denied (302 to `login.php`) on every page
that needs a login. So the compare is right, but it asks a person to review
23 cells on an application with no IDOR. The run by hand (156 requests, 40
shapes) also picked 4 `minimise` flows from the scans as references
(bug 6).

## Juice Shop 20.5.0

### Crawl and sessions

- The anonymous HTTP crawl sent 197 requests in 20 s and recorded 192
  shapes. 127 of the answers were the SPA's 9,984-byte index page: 71 client
  routes read from `main.js`, and 56 script names (`main.js`,
  `chunk-*.js`) resolved under those routes (`/2fa/main.js`). The page has
  `<base href="/">`; the crawl ignores it (bug 5). 43 requests reached
  `/api/*` and `/rest/*`, 3 reached `/redirect`.
- The crawl did not reach `/rest/products/search`, `/rest/basket/{id}`,
  `/rest/user/login` (POST), `/profile` (POST), `/b2b/v2/orders`,
  `/file-upload`, `/metrics` or `/api-docs`. `robots.txt` names `/ftp`; the
  default `[crawl] robots = list` lists it and does not fetch it.
- The browser crawl (anonymous, 1,003 requests, 121 s) explored 2 pages and
  24 actions. The page never went quiet (socket.io polling), so each page hit
  the 120 s cap. It reloaded the shell about 20 times (each reload is about
  50 requests). It did reach `/rest/products/search?q=` and
  `/rest/products/{id}/reviews`. As jim (a bearer-header session) it found
  nothing new: the SPA keeps its login in localStorage, so the header does
  not make the app show the logged-in pages.
- The authenticated HTTP crawl as jim found the same 197 requests.
- `sessions capture` recognised the JSON login and stored the token as an
  `Authorization` header. The proposed logged-out rule `status:401` paused
  jim during the crawl (bug 3). The rule was set by hand:
  `status:401 and res.body:"reading 'data'"`.
- History for the scans therefore came from the browse list in the script
  (search, basket, cards, addresses, orders, reviews, profile, ftp,
  track-order, users, login, address and basket POSTs, review PUT).

### Scans

| Scan | Endpoints | Requests | Wall time | New findings |
| --- | --- | --- | --- | --- |
| standard, GET only, first run | 63 | 6,362 | 640 s | 0 active; the app died (below) |
| standard, GET only, rerun | 62 | 8,799 | 883 s | 0 active |
| standard, `--methods all` | 66 | 9,688 | 975 s | 0 active |
| authz compare jim vs bender, anon | 63 shapes | 211 | 20 s | rows only |

The scans used the API and server pages only (`/rest/*`, `/api/*`,
`/redirect`, `/ftp`, `/profile`, `/.well-known/*`). Over all 266 endpoints
the plan was at least 62,923 requests, mostly the SPA index and bundles.

The first GET scan killed Juice Shop. `GET /rest/products/tpa9526cc3/reviews`
(the probe marker in the path) reaches a MarsDB `$where` that evaluates
`this.product == tpa9526cc3`. The ReferenceError is not caught and Node
exits. That is Juice Shop's NoSQL injection. teapot has no NoSQL check, so
it reported nothing. The scan then sent its remaining requests to a closed
port: 160 `connect-failed` refusals, 5 errors, state `completed`, no
warning that the target went away (bug 4). The rerun left that endpoint out.

### Per issue

| Issue (challenge) | Endpoint and point | Class | Result | Reason |
| --- | --- | --- | --- | --- |
| Database schema / Christmas special | `GET /rest/products/search?q=` | sqli | missed | Error: SQLite says `SQLITE_ERROR: near "'%'": syntax error`; the signature list has `sqlite error` with a space (G1). Boolean: the value sits in `LIKE '%q%'` inside `((...))`; `apple' AND '1'='1` gives `'1'='1%'`, false, so "true" already differs from the baseline (G2). Time: SQLite has no `SLEEP`. |
| Login Admin / Login Jim | `POST /rest/user/login`, JSON `email` | sqli | missed | The scan took the newest login flow of the shape, a failed login for `nobody@juice-sh.op`. SQL payloads went to `password` only (which Juice Shop hashes before the query). `email` got none: `safe_base` accepts only `[A-Za-z0-9_.-]`, so every SQL check returns before sending on an email, a name with a space, a URL or a path (G4). |
| Allowlist bypass | `GET /redirect?to=` | redirect | missed | Juice Shop accepts a target that contains an allowlisted URL anywhere. The three shapes send only `https://example.invalid/`; the answer is 406 (G5). |
| SSTi | `POST /profile`, `username` | ssti | missed | Second order: the template runs on the next `GET /profile`. The check reads only the answer to its own request (302). |
| Reflected XSS | `/#/track-result?id=` | xss | N/A | Rendered by the client from JSON (`/rest/track-order/{id}`); `xss.reflected` needs an HTML answer by design. |
| DOM XSS, stored XSS (feedback, reviews) | client side | - | N/A | Not claimed. |
| Error handling (stack trace) | every 500 page | disclosure | missed | Express writes `<li> &nbsp; &nbsp;at /juice-shop/...`. The Node frame regex wants white space before `at`; here it is `;` (G7). |
| Confidential document (`/ftp` listing) | `GET /ftp/` | disclosure | missed | `serve-index` titles the page `listing directory /ftp/`. The check knows `Index of /` and `Directory listing for /` only (G8). |
| JWT without expiry | login answer, header, cookie | jwt | found | `jwt.no-expiry`, true. |
| Password hash in the JWT | login answer | jwt | missed | The claim `data` is an object holding `email`, `password` (an MD5 hash) and `totpSecret`. `jwt.sensitive-claims` reads only top-level claims and skips tables (G10). |
| View another user's basket | `GET /rest/basket/{id}` | authz | found | bender got jim's basket: `same`, `seen-only-as`, bodies identical. |
| Other users' records | `GET /api/Users/{id}` | authz | found | As bender: jim's record, `same`, `seen-only-as`. (Forged reviews, a PUT, were not compared: `--methods get`.) |
| NoSQL DoS / manipulation | `/rest/products/{id}/reviews` | - | N/A | Not claimed; the scan crashed the app (above). |
| XXE data access | `/file-upload` | xxe | N/A | Juice Shop marks the XXE challenges unavailable in Docker, and a multipart upload is not an XML point. |
| Missing headers, cookie flags | `/`, `/profile` | passive | found | CSP missing and weak, framing, nosniff, permissions and referrer policy; the `token` cookie has no HttpOnly, SameSite or Secure. True. |

### False positives (checked by hand)

| Finding | Why it is false |
| --- | --- |
| `disclosure.internal-ip`, 7 endpoints (`/profile`, `/dataerasure`, `/rest/order-history`, `/rest/saveLoginIp`, `/rest/user/whoami`, `/api/Users/{id}`, `/rest/user/change-password`) | The address is the client's own: `Blocked illegal activity by ::ffff:172.16.0.35` and `lastLoginIp`. On `/rest/admin/application-configuration` the address `192.168.99.100` is in the shipped config; that one is true but harmless. |
| `cookies.session-in-url` on `/socket.io` (3 findings, 1 group) | `sid` is the Engine.IO transport id, which the protocol puts in the query. It is not the login session. |
| authz compare: `GET /profile` as bender `same`, `seen-only-as` | The two pages differ in one place, the user's own email (similarity 0.99). That difference is what correct access control looks like. Classed `same` (bug 8). |

### authz compare

The compare sent 211 requests for 63 shapes (58 `same`, 13 `different`,
15 `denied`, 40 skipped). It swapped both the bearer header and the
`token` cookie to bender's values, which is right. Of the `same` cells as
bender, 10 are marked `seen-only-as`:

| Cell | Verdict by hand |
| --- | --- |
| `/rest/basket/2` | true: jim's basket (the challenge) |
| `/api/Users/2`, `/api/Users` | true: other users' records |
| `/api/BasketItems`, `/api/Complaints`, `/rest/user/authentication-details/` | true: every user's rows to any customer |
| `/api/Feedbacks/1` | public by design (anon sees it too through `/api/Feedbacks`) |
| `/rest/order-history`, `/rest/deluxe-membership` | not an issue: both users get the same non-personal answer |
| `/profile` | false: the pages differ in the email (bug 8) |

## VAmPI

### Crawl and sessions

- The HTTP crawl found `/` only (3 requests). VAmPI links nothing; its
  OpenAPI document is at `/openapi.json` and the UI at `/ui/`. teapot has no
  OpenAPI import yet (release 1.1).
- `sessions capture` recognised the JSON login and the bearer token.
  `sessions check --save` proposed `status:401`, which is right here.

### Scans

| Scan | Endpoints | Requests | Wall time | New findings |
| --- | --- | --- | --- | --- |
| standard, GET only | 9 | 1,054 | 105 s | 2 |
| standard, `--methods all` | 13 | 1,868 | 187 s | 0 |
| authz compare name1 vs name2, anon, filter with `not tag:scan*` (script run) | 9 shapes | 32 | 4 s | rows only |
| authz compare, first try with the default selection | 1,088 flows | 1,088 | 110 s | 912 rows skipped (bug 6) |

### Per issue

| Issue | Endpoint and point | Class | Result | Reason |
| --- | --- | --- | --- | --- |
| SQL injection | `GET /users/v1/{username}`, path | sqli | found | `sqli.boolean`. `sqli.error` missed it: the error is `sqlite3.OperationalError: unrecognized token`, and the list has `sqlite3::` (G1). |
| BOLA on books | `GET /books/v1/{title}` | authz | found | name2 got name1's secret: `same`, marked `seen-only-as`. |
| Debug traceback (Werkzeug debugger on; not in VAmPI's list, but real) | answers to `'` in the username | disclosure | missed | The traceback appears only in answers to scan payloads, and passive checks skip scan flows (`skipped_origin`). It was reported in the run by hand only because the first, wrong compare (bug 6) replayed scan flows as `replay` flows (G14). |
| Excessive data exposure | `GET /users/v1/_debug` | - | N/A | Passwords in JSON; no claimed check reads them. |
| Unauthorized password change, mass assignment, user enumeration, ReDoS, rate limits, weak JWT key | - | - | N/A | Not claimed classes (the password change was not browsed either). |

No false positives. `disclosure.server-banner` (`Werkzeug/... Python/...`)
is true.

## Check gaps

These are concrete changes for bn-a86r and bn-36jp. None was made here.

| Id | File | What is missing |
| --- | --- | --- |
| G1 | `crates/teapot-lua/bundled/active-sqli.lua`, `SIGNATURES` | SQLite as Node and Python report it: `SQLITE_ERROR` (sqlite3 npm, Sequelize), `sqlite3.OperationalError`, `unrecognized token`, `near "...": syntax error`. Both SQLite targets were missed by `sqli.error` for this alone. |
| G2 | `active-sqli.lua`, `sqli.boolean` | Only `' AND '1'='1` / `' AND '1'='2`. Missing: the LIKE context (`x%' AND 1=1 AND '%'='` vs `... 1=2 ...`, checked by hand on Juice Shop: products vs `[]`), closing parentheses (`'))`), comment terminators (`-- -`, `#`), and the numeric form (`1 AND 1=1`). |
| G3 | `active-sqli.lua`, `sqli.time` | The delays are `<value> AND SLEEP(n)` with no quote, so they work only in a numeric context. DVWA's string context needs `' AND SLEEP(n)-- -` (or `' AND SLEEP(n) AND '1'='1`). Also no `pg_sleep`, `WAITFOR DELAY` or SQLite `randomblob` forms. |
| G4 | `active-sqli.lua`, `safe_base` | `[A-Za-z0-9_.-]{1,128}` rejects every email, URL, path, name with a space and JSON value with `@`, `+`, `:` or `/`. The point is then not tested at all, silently. At least `@ + : / space` are safe to replay inside the quoted payloads; or fall back to a fixed base such as `1` or `a`. |
| G5 | `crates/teapot-lua/bundled/active-redirect-crlf.lua`, `SHAPES` | Allowlist bypass shapes: the reserved host followed by the captured value (`https://example.invalid/?x=<original>`, `https://example.invalid#<original>`, `https://<original-host>.example.invalid/`, `https://<original-host>@example.invalid/`). |
| G6 | `crates/teapot-lua/bundled/active-path-traversal.lua`, `PAYLOADS` | Only two `../` levels. DVWA's file is five levels down; only the absolute variant found it. Use six to eight levels, and add the filter-evasion forms `....//`, `..;/` and a null-byte suffix for the extension-forcing case. |
| G7 | `crates/teapot-lua/bundled/passive-disclosure.lua`, the Node frame | The frame needs `\s` before `at`. HTML error pages (Express's default) write `&nbsp;at`. Strip tags and decode `&nbsp;` before matching, or allow `;` and `>` before `at`. Also frames with no parentheses (`at /path/file.js:18:18`). |
| G8 | `passive-disclosure.lua`, `disclosure.directory-listing` | Only Apache/nginx (`Index of /`) and Python (`Directory listing for /`) titles. Add Node `serve-index` (`listing directory /`) and IIS (`<host> - /`). Tomcat's `Directory Listing For /` already matches (the match ignores case). |
| G9 | `crates/teapot-lua/bundled/active-xss.lua`, `html-attr-url` | The `url` proof accepts `javascript:` in any `src`, including `<script src>` and `<img src>`, where it does not run. Restrict it to `href`, `action`, `formaction`, `iframe src` and `object data`, and try the attribute breakout first. |
| G10 | `crates/teapot-lua/bundled/passive-jwt.lua`, `jwt.sensitive-claims` | Reads only top-level claims. Walk nested tables (bounded depth and count): Juice Shop puts `password` and `totpSecret` under `data`. |
| G11 | `crates/teapot-lua/bundled/active-ssti.lua` and the scan planner | Second-order reflection: after a payload to a POST point, read the page the answer redirects to (or the captured GET of the same resource). Juice Shop's `/profile` and DVWA's guestbook both need it. |
| G12 | `passive-csrf.lua` | GET forms that change state (DVWA's password change) are not judged. A GET form with a password field is a strong sign. |
| G13 | crawler | It follows links and GET forms that change state (`security.php?phpids=on`, a password-change GET form). A GET form with a password field, and links whose query sets a flag (`=on`, `=off`, `enable`, `disable`), could be avoided like logout. |
| G14 | `crates/teapot-engine/src/checks/passive.rs`, `skipped_origin` | Passive checks skip scan responses, so an error page that only a payload causes (a traceback, a database error, a debugger) is never reported unless `[checks] passive-origins` is set. Run the disclosure checks (stack trace, SQL error, debugger) on scan answers by default, deduplicated per endpoint. |

> **bn-a86r (2026-12): G1-G4 implemented; G4 narrowed after security review cr-yp1k2w.** `active-sqli.lua` now: **(G1)** recognises the SQLite error spellings Node (`sqlite3`, Sequelize) and Python (`sqlite3.OperationalError`) report, via extended signature needles and a verify regex; the Python needle requires the `sqlite3.operationalerror` context, so a bare `unrecognized token` from an unrelated parser stays silent (cr-yp1k2w round 1). **(G2)** `sqli.boolean` tries a ladder of variants - `numeric` (only for a numeric base), `string`, `like` (`%' AND 1=1 AND '%'='` for a `LIKE '%q%'` context), `comment` (`-- -`) and `paren` (`'))`) - most common first, the per-profile payload ceiling ending the ladder. **(G3)** `sqli.time` screens a ladder of delay shapes - `mysql-numeric`, `mysql-string` (quoted), `postgres` (`pg_sleep`) and `mssql` (`WAITFOR DELAY`) - each shape self-screens on the host's timing lane before it measures, and the SQLite `randomblob` form is deliberately absent (a 300 MB allocation is a denial of service at the target, not a probe). **(G4)** the `safe_base` grammar is widened with `@`, `:` and space (the engine escapes each payload for the point's location, so those are inert inside a quoted payload), so an email or a spaced name is tested rather than silently skipped. A URL or path value carries a slash or a plus, which the point writes do not preserve across locations (a raw `/` in a path segment splits the route; a raw `+` in a query or form is written raw and a form decoder reads it as a space), so `safe_base` rejected those bases (cr-yp1k2w round 1, HIGH th-21nevt) and that slice of G4 stayed open (round 2, MEDIUM th-2y12mx) until bn-10kc. **bn-10kc (2026-12) closes it:** the point writer has an appended write (`write::write_appended`, `ctx.point:with(tail, {append = true})`) that sends the captured value's own bytes in a query, form or path (a `%2F`, `%2B` or `%25` stays so) and escapes only the tail; every SQL probe is written that way, and `safe_base` now also takes `/`, `+` and `%`. A lab test (`url_valued_path_and_query_bases_are_probed_on_the_captured_route`) scans an origin with a URL-valued path segment and query value and finds both, with every probe on the captured route and value. This holds for scans of captured flows only: on a `scan start --macro` scan every request is built from a fresh run of the macro, which cannot be proved to be the request the check read, so the engine refused appended writes there (`macro-target`) and the SQL checks kept their whole-value writes and the narrower grammar without `/`, `+` and `%` (review cr-wbzw8t round 6). **bn-1899 (2026-12) lifts that:** the engine now writes an edit into a fresh build only at the field it proves is the planned one (the same endpoint, raw name, occurrence and position), so appended writes are taken on macro scans too and the SQL checks probe URL- and path-valued bases there. Each gap has a unit fixture in `crates/teapot-lua/src/check/bundled_sqli_tests.rs` that fails before the fix and passes after. The testbed's planted sqli cases and clean controls stay exact: `active_sqli`, `m5_false_positives`, the teapot-testbed suite and the M5 exit demonstration all pass with no new false positives. The Juice Shop and DVWA re-runs (`scripts/third-party-validation.sh juice`) need Docker, which was not available for this fix; Juice Shop's search miss (LIKE context, G2) and login miss (email base, G4) are the variants above. G5-G14 moved to sibling bones (lead narrowing, 2026-12-02).

> **bn-3bhm (2026-12): G11 implemented as two opt-in checks.** `scan start --stored` adds `xss.stored` and `ssti.stored` (`crates/teapot-lua/bundled/active-stored.lua`), which are never in the default set. Each submission carries a marker unique to the endpoint, point, check and attempt (`ctx:marker`). The XSS payload is an inert custom element `tp-<marker>`; the SSTI value holds the four syntaxes, each after its own marker. `ctx:readback` then re-fetches the same-origin target of the submission's redirect and the in-scope GET pages that history knows for the origin, at most 8 a run and 256 a scan. Each read-back is a fresh GET in the submission's scope (its credentials and custom scope headers such as `X-Tenant`), never a history flow's credentials, conditions or a target that carries the marker, and only a whole `200` page counts as read. A finding needs the live form on a read-back page (the element in the parsed DOM, or the product right after the marker), and its evidence and detail name both the submission and the read-back page. A page left unread makes the run unevaluated, never a clean negative. The testbed fixtures are `/app/stored/`: a raw board, an evaluated profile view and an escaped control board. They are tested in `crates/teapot-engine/tests/lab/active_stored.rs`. Juice Shop's `/profile` and DVWA's guestbook were not scanned again here.

## teapot bugs

1. **`sessions capture` refuses a login whose password is a word of the
   macro** (`capture-leak`). DVWA's admin password is `password`, the same as
   the field name, so `leaks()` finds it in the macro text.
   Repro: DVWA, log in as admin/password through the proxy,
   `teapot sessions capture admin --from <POST /login.php>`. Code:
   `crates/teapot-engine/src/sessions/capture.rs` `Capture::leaks` (plain
   substring search of every forbidden value).
2. **The logged-out proposer ignores a relative `Location`.** DVWA answers
   `302 Location: login.php`; `sessions check --save` says "not by a 401, a
   redirect or a sign-in phrase". Code:
   `crates/teapot-core/src/session/logged_out.rs` `location_path`
   (`strip_prefix('/')?` returns `None`).
3. **A proposed `status:401` rule pauses a session on an ordinary 401.**
   Juice Shop: `sessions check jim --url /api/Cards --save` proposes
   `status:401`. The crawl then requests `/rest/user/change-password?current=`,
   which answers 401 "Password cannot be empty." while logged in, and jim is
   paused ("logged out again straight after a login"). The crawl fails with
   `session-paused`. The proposal comes from one URL but applies to the
   whole site; it could add the anon body text, as the redirect rule adds
   the path.
4. **A scan does not notice that the target died.** After Juice Shop
   exited, scan 7 sent its remaining work to a closed port: 160
   `connect-failed` refusals, `state completed`, `findings 0`, no warning.
   It should stop (or pause) after a run of connection failures on a host
   that answered before, and say so in `incomplete`.
5. **The HTTP crawl ignores `<base href>`.** Juice Shop's index has
   `<base href="/">` and `<script src="main.js">`; the crawl requested
   `/2fa/main.js`, `/address/edit/main.js` and 54 more.
6. **A second scan or compare over the same filter selects nothing, or the
   wrong flows.** `scan start` lists the newest `MAX_FLOWS * 2` (4,000)
   flows that match, then drops scan, fuzz, race and minimise flows. After
   one scan of 5,000 requests, the page holds only scan flows: the second
   scan plans 0 endpoints, says "the newest 0 were used" and fails with
   `nothing-to-scan`. Repro: DVWA, run the GET scan, then the same filter
   with `--methods all`. Code: `crates/teapot-engine/src/commands/scan.rs`
   `select()`: the origin test `skipped_origin` runs after the `limit`, not
   in the filter. `authz compare` does not drop them at all: with the
   default selection on VAmPI it took 1,088 scan and minimise flows as
   references, skipped 912 and stored them in the matrix. Workaround used:
   `not tag:scan* not tag:minimise` in every filter.
7. **`doctor` says no browser when `browser.path` is set but not approved.**
   With `browser.path` set in the project config, `doctor` reports "no
   Chromium ... found"; the crawl says `browser-config-not-approved`. The
   approval (`teapot browser --approve-config`) needs a terminal, so a
   script cannot use `browser.path`; the script puts the browser on `PATH`.
8. **`authz compare` calls two pages `same` when they differ only in the
   identity.** Juice Shop `/profile` as jim and as bender differ in the
   email shown (similarity 0.99, `flows diff` shows the one line), and the
   cell is `same` with `seen-only-as`. An answer that names the requesting
   user is the opposite of an IDOR. The similarity threshold could exclude
   differences that contain a session's own identity
   (`sessions capture` records it as `login_identity`).
   Fixed by bn-28z2: each session's identity values are masked first, and
   such a cell is `own-data` when the identity is declared
   (`sessions set NAME --identity`; a token claim or a login macro literal
   is the target's word and does not prove it); one user's identity in the other's answer
   stays `same` (or `different`) with the reason `other-identity`, and the
   matrix marks it `L` and lists it under `--surprising` whatever its class.

Not a bug, but a trap for scripts: under a deep `XDG_RUNTIME_DIR` (here a
workspace `target/`) the control socket path passes 107 bytes and the engine
refuses to start. The error says so; the script uses a short directory
under `/tmp`.

## Timing and cost

The run by hand took about 2 hours, mostly the scans. Juice Shop: 883 s and
975 s for about 9,000 to 10,000 requests each (10 requests a second against
a local app). DVWA: 530 s and 624 s. VAmPI: 105 s and 187 s. The scans run
one endpoint at a time (bn-1b46), and the timing checks wait 2 and 4 s on
each point that reacts. Juice Shop's full history (266 endpoints) would plan
at least 62,923 requests.

The script reproduced the DVWA and VAmPI runs: the same request counts for
the DVWA scans (5,297 and 6,108) and the VAmPI GET scan (1,054), and the
same findings per check. The VAmPI `--methods all` scan sent 1,658 requests
in the script and 1,868 by hand; the difference was not looked into.

The script's Juice Shop run (58 minutes in all) gave the same result with a
slightly different history: GET scan 59 endpoints, 7,778 requests, 784 s;
`--methods all` 63 endpoints, 8,667 requests, 875 s; no active finding; the
same passive findings; the compare (199 requests) marked the same basket,
users, basket items, complaints and authentication-details cells
`seen-only-as`. Juice Shop stayed up.

## Reproducing

```sh
cargo build --release -p teapot
CHROME=/path/to/chrome-for-testing/chrome scripts/third-party-validation.sh all
```

The output goes to `target/third-party/<app>/`: one JSON file per step
(`crawl-*.json`, `scan-get.json`, `scan-all.json`, `authz.json`), the
findings (`findings-export.json`), `times.tsv` with each step's exit and
seconds, and the project itself. The containers are named
`tpv-<app>-<run tag>`; the script stops its engines and removes only the
containers it created, by ID, on exit (`KEEP=1` keeps them). A port already
in use stops the run. It clears the proxy variables, so no request leaves
for an ambient proxy. Give a fresh `OUT` for a second run. Juice Shop's
`/ftp/` answer is 59 bytes shorter than its `Content-Length` (also without
teapot); curl reports exit 18 and the script logs it and goes on.

## Not done

- No ZAP baseline on the same history (the bone asks for it as a reference
  point). It needs a ZAP container and an import of the history.
- DVWA at security level medium, and WebGoat or bWAPP for XXE and SSTI.
  Neither Juice Shop (XXE disabled in Docker) nor VAmPI exercises XXE, and no
  target exercised first-order SSTI.
- The run was not enforced: playpen refuses a loopback pass. The bone asked
  for a non-loopback bridge address; the brief for this run said 127.0.0.1.
