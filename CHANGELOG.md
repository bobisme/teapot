# Changelog

Release notes for each published version of teapot. Releases target Linux
x86_64 with glibc. Commands and file formats may change before 1.0.

## Unreleased

### New

- `teapot templates list DIR` reads the Nuclei templates of a checkout you have
  and shows which ones teapot supports and, with `--unsupported`, why it does not
  support the others. It cannot run them yet (bn-2c0uw).

### Changed

- JSON: `body_similarity` of `flows diff` (`summary`) and of `flows replay`
  (`diff`) is a number or null. It is null when a body is not there to
  compare: the flow had not ended, it broke off, or an import lacks the
  body; or when nothing is known of two bodies over the 20 MiB decode limit,
  as with different content codings. Before, it was `0.0`, which said the
  bodies had nothing in common (bn-92d4e).
- `flows diff` names such a body in `summary.incomplete`, with the new reason
  `missing` where the head announces a body that is not stored. The HAR gives
  it the size `-1` and says why in `_teapot.requestBodyCapture` or
  `responseBodyCapture`; `findings export` in `body_capture` (bn-92d4e).
- `authz compare` leaves out flows whose request body is not stored
  (`skipped_body_unknown`), keeps the real reason of a skipped cell, and
  counts the reasons in `skipped_reasons` (bn-1u63l).
- `flows replay --as-sent` no longer repeats a raw send that timed out and
  whose announced body is not stored (bn-92d4e).
- While a command writes to a project with no engine (an import, a backup), other
  commands and `proxy start` fail with the reason `project-busy` and name it.
  Before, they said that an engine was running (bn-292ew).
- A scan that lost anything to a challenge is `incomplete: blocked-endpoints`:
  a point, an endpoint or one request of a check. Before, more than half of the
  endpoints had to be blocked, so a scan that ran none of its checks could be
  complete. `scan start --wait` then exits 3. The message and `not_tested` say
  who challenged how many requests and how many check runs that cost
  (bn-34b72).
- An endpoint whose own request got no answer to judge by is `unanswered`, and
  the scan `incomplete: unanswered-endpoints`. Before, it was called `blocked`
  (bn-34b72).
- A scan is `incomplete: unanswered-endpoints` too when a probe of a point, or a
  request of a check, got no whole answer (a timeout, a closed connection) or was
  refused, for example because the session is paused. Before, it was complete, and
  `baselines diff` could call a finding gone. It does not count when the check
  asked for the same again and was answered, or when the missing answer is the
  evidence of its finding (bn-3hyqs).
- `progress.work_skipped` says `out-of-scope` for a point whose probe leaves the
  scope, for example a part of the path that the scope names. Before, it said
  `ended`. Such a scan is complete (bn-3hyqs).
- When only a scan's test requests were challenged, the advice is to have the
  site's owner let your address through, not the impersonate backend
  (bn-34b72).
- `probe.blocked` counts a point that reacted before it was challenged; it was
  in `probe.reacted` (bn-34b72).
- `baselines diff` does not call a finding gone when its check left payloads out
  or met a challenge (bn-34b72).
- Exit code: `crawl start --wait` exits 3 (reason `incomplete`), with its
  report, when the pass, a stop, too many refusals or a failure cut the crawl
  short. Before, it exited 0. A crawl that ends on its own budget still exits
  0 (bn-1ee6v). A crawl that read no page because the selected upstream backend
  refused its requests exits 3 too (bn-34b72).
- `proxy setup` refuses an address the proxy has no address for: an IPv6 one
  while the proxy listens on `0.0.0.0`. Before, the page and `proxy qr` told
  the phone to use `0.0.0.0` (bn-2l728).
- Request trailers are sent on when teapot holds the body for a stage, and by
  `flows replay` over HTTP/1. Before, they were dropped. A request is
  refused when a trailer has the name of a framing, routing, connection or
  credential field, of `User-Agent` or a `Sec-CH-UA` field, of a session's own
  header, or of a field in the head. A trailer that `Connection` names is left
  out, over HTTP/2 too, and a redirect to another origin takes none along
  (bn-347dj).
- A scan with an endpoint that got nothing but refusals of the selected
  upstream backend is `incomplete: backend-refused`, also when other endpoints
  were scanned. Such an endpoint has the state `refused` and counts in
  `progress.endpoints_refused`, and `refused_hosts` names its host. Before, it
  was `blocked` or `unreachable`, as if the target had done it (bn-228o,
  bn-2dm1e).
- A scan is also `incomplete: backend-refused` when the backend refused only
  some requests of an endpoint: a probe of one point, or a request of a check.
  The endpoint is `partial` and counts in `progress.endpoints_partly_refused`.
  Before, such a scan was complete. This is so for most scans of a host set to
  impersonate, because that backend refuses the `<` and `>` of the scan's own
  probe in a path or a query; `scan start --wait` then fails its gate. The
  message and `not_tested` say why, on how many points, and for which checks
  (bn-2dm1e).
- A refusal of the impersonate backend names the characters of the URL that it
  cannot send. Before, it said "the checked request scope is invalid"
  (bn-2dm1e).
- Refused hosts that one `upstream.backend` entry covers get one advice with
  its command, not one for each host (bn-2dm1e).
- `fuzz start --wait` exits 4 (`send-refused`), not 2 (`job-failed`), when the
  backend refused everything and nothing was sent (bn-228o).
- JSON: scan, fuzz and race results have `backend_refused`, as a crawl has:
  the refused requests by host, the reason, and the command back to native.
  All of these jobs give the same advice from it (bn-228o).
- A host set to impersonate on a teapot built without that backend is refused
  (exit 4, `backend-refused`; the proxy answers 403). Before, it read as a
  failed connect to the target (exit 2, 502) (bn-228o).
- `upstream backend set` and `config set upstream.backend` refuse impersonate
  for an IP address (`impersonate-address-host`). A config.toml that has one
  still loads (bn-228o).
- `api import` of a description imported before, with another `--server`, closes
  the open leads of `api diff` that no longer hold and says why in each
  (`leads_closed` counts them). A dismissed or promoted lead stays as it is
  (bn-20fd8).

### Fixed

- `backend_refused[].fix` of a crawl is the command that works now; it was
  always null when read from a stored job (bn-228o).
- A refused request that was captured through the proxy is listed with its URL;
  the scheme and host were there twice (bn-228o).
- The TUI no longer freezes or loses its borders and colours while the engine
  is slow to answer. Opening a few views was enough: with 12 reads waiting it
  drew plain text, with 16 nothing at all (bn-280fe).
- `oob poll` counts and lists only the interactions of the server it asked.
  Those of another server took places in the list of 1,000 (bn-2hja8).
- The fields that a GraphQL request asks for through fragments are seen
  (bn-1m7hp).
- `token decode` and the other token commands say `token-masked`, and how to go
  on, for a flow whose token teapot masked. Before, they said that it holds no
  token (bn-1yp7x).
- `token attack --methods all` is refused for what is wrong with it (the plan,
  the scope, a full engine) before it asks for `--yes` (bn-2tajq).
- `stop`, `proxy stop` and `proxy status` work while every control connection
  of the engine is taken, whatever holds them. Before, they were refused with
  `too-many-connections` (bn-qf6gq).
- In the TUI, a key that changes what a view reads (the filters of Findings,
  Leads, Jobs and the session matrix, the order of fuzz results) no longer
  starts a read beside the one that runs. When that one ends, one more asks
  with the last choice (bn-qf6gq).
- `proxy start --detach`, the TUI and every command that starts an engine wait
  while the engine upgrades the project store, and say on standard error what
  it does. Before, they gave up after 60 s and stopped it, which undid the
  upgrade: a large project from 0.1 could only be upgraded in the foreground.
  When nothing moves for 60 s the engine is left running and named, and other
  commands say that an upgrade runs. `teapot demo --detach` does the same for
  an old demo project (bn-38jzk).
- The leads of `api diff` link the flows that show them, so `leads show` and
  the mark in the flow list lead to the evidence. A comparison that finds the
  same flows again no longer counts as a new sighting (bn-13a6o).
- `params discover` from a request that already carries a name found before
  finds the other names as the leads they are, and makes no second lead for
  them (bn-gcg6).
- A reload of an OAuth callback that carries a token and no `state` raises no
  second `oauth.no-state` lead, unless it may answer a later authorization
  (bn-15xzj).
- `requests lookup` without an engine no longer says that an engine stopped
  when it cannot tell: `evidence.engine_running` is null then (bn-2frw4).
- The commands `ca removal` prints never delete a certificate file that another
  program put in place of teapot's while they ran, and `projects remove` never
  removes a directory that came in place of the one it checked (bn-1k1oh).
- `projects list` lists the projects also when no engine answers for the
  current one, and says what holds it. An unreadable project directory is
  named with its permissions, not with `teapot doctor`, which fails the same
  way (bn-37n0h).
- `requests lookup` and `jobs lookup` without an engine find the receipts of a
  project that was moved, with the pass it has now (bn-37n0h).

## 0.2.1

A patch release. No schema or protocol change: projects and peers of 0.2.0
work as they are.

### Fixed

- The TUI shows every frame however slowly it draws. Before, a frame that
  took longer than 16 ms was never shown, and slow frames could blank the
  screen for good, so the TUI froze or went blank on a slow host, in a
  large terminal or over SSH (bn-38jm1).
- `proxy stop` no longer reports success while the engine still holds the
  project. An engine lock is reported free only when it can be taken; a
  lock held with an unreadable record is held by an unknown process, and
  stop keeps waiting on any lock error and names it if it times out
  (bn-3t691).
- Redaction of a URL query too large for the work meter masks it at once
  instead of reading every pair first; the output is the same (bn-1lfi8).

### Testing

- A test that needs something of the host (sshd, user namespaces, a
  terminal, a client program) skips only through one helper, and fails in
  CI instead of skipping; CI now provides those facilities (bn-1ct1r).

## 0.2.0

The M6.5 milestone ("release 1.1"). The qualification record is
[notes/m6-5-exit.md](notes/m6-5-exit.md).

### Upgrading

- The first engine start of 0.2.0 migrates a 0.1.0 project to schema 24,
  one transaction per version. Migration is forward only: 0.1.0 refuses a
  migrated project ("upgrade teapot"). Run `teapot projects backup` first
  if you may go back.
- A config file edited by 0.2.0 may not load in 0.1.0, which rejects
  unknown keys.
- The control protocol is still 2. A 0.1.0 client and a 0.2.0 engine can
  talk, but a command new in 0.2.0 fails on a 0.1.0 engine with its
  unknown-command error.
- API descriptions are not migrated. Import them again.

### New

- **API import, inference and diff.** `api import` reads OpenAPI 3,
  Swagger 2, Postman and GraphQL introspection from a file or a URL (the
  URL fetch goes through scope and the pass). `api infer` writes an OpenAPI
  3.1 description of a host's captured traffic. `api diff` compares the
  imported operations with observed traffic. `crawl start --from-api`
  queues the imported operations, safe methods by default.
- **Hidden parameter discovery.** `params discover` finds query, body,
  header and cookie parameters by batched probes with controls. Each
  discovery is a `params.discovered` lead and is marked in `params list`.
- **JWT workbench.** `token decode`, `edit`, `sign` (HS*, RS*, PS*,
  ES256/384), `crack` (an HMAC secret against a word list, offline) and
  `attack` (13 known verification mistakes against one endpoint). `token
  edit --apply` and `token sign --apply` send the new token on a saved flow.
- **CI baselines.** `baselines save|list|show|export|import|diff` keep a
  finished scan as a portable baseline. `scan start --wait --baseline NAME
  --fail-on new` exits 3 on new findings, an incomplete run or a run that
  cannot be compared.
- **Remote attach.** `teapot --remote DEST` runs the CLI or the TUI against
  an engine on another host through `ssh DEST teapot engine pipe`. No
  network control port is opened. A TUI attach logs in once.
- **Phone setup.** `proxy setup --address ADDR` serves the setup page and
  the CA certificate on one chosen address for at most an hour. `proxy qr`
  prints its URL as a QR code.
- **Out-of-band server and blind checks** (brought forward from M7).
  `teapot oob serve` records HTTP, HTTPS and DNS interactions for minted
  labels. `oob status|mint|poll|show|export` bind a project to it. The
  blind checks `ssrf.oob`, `xxe.oob`, `cmdi.oob` and `ssti.oob` use it,
  with a path-fetch control and a session drift check.
- **Second-order scans.** `scan start --stored` plants inert markers and
  reads back known history pages.
- **Stale CSRF tokens.** A replay or send with a stale CSRF token refreshes
  it from a fresh GET of its source page.
- **Upstream backend commands.** `upstream backend set|unset|list` and
  `upstream override list|clear` (recover a host from an automatic
  impersonation switch).
- **Body search.** The body text index is now FTS5 `detail=full`. A body
  phrase is answered by the index. The upgrade rebuilds the index once.
- **Engine log.** A detached engine writes one bounded, masked log file,
  named by `proxy status`.

### Fixed

- Secrets are masked in more places: encoded forms (percent, HTML
  references, `\u` escapes, base64), PEM keys inside HTML and XML bodies,
  URL user information everywhere, cut bodies and notes, and a detached
  engine's own output.
- Every JWT read goes through one reader that refuses duplicate keys and
  deep nesting. A refused token is never reported as clean.
- Every command teapot prints is quoted for the shell word by word.
- No program teapot starts inherits a descriptor teapot inherited.
- Text output and the TUI measure columns by display width, so wide and
  combining characters line up, and summaries fit 80 columns.
- List pages (`sitemap show`, `leads`, `findings list`, `params list`) read
  in one snapshot, so a page no longer contradicts itself.
- A `flows tail` no longer loses a flow recorded while it subscribes.
- A challenge never switches an address host to impersonate. A failed
  clearance solve is remembered per host, and the scan report lists each
  host that was not cleared and why.
- A connect failure on any job path counts toward the target's stop.
- Scan findings key by the original endpoint, so payload-mangled paths no
  longer flood findings.
- `sessions create` over an existing session edits it in place.
- Repeated form and query fields each get their own substitution, and a
  JSON body with a duplicate key is refused.

### Known limits

- The `impersonate` backend is unchanged from 0.1.0: GET and HEAD only, no
  request bodies, HTTP/1 only, one request at a time. Bodies and HTTP/2
  (bn-3v5y) moved to M7.
- Linux x86_64 with glibc is the only qualified platform.

## 0.1.0

The first packaged release (M6). See [notes/m6-exit.md](notes/m6-exit.md).
