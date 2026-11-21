# M4: plan fixes and open questions

Written against notes/plan.md at `c1eed32` (M2 closed, M3 not started), the code on main, notes/m0-spikes.md, m1-exit.md, m2-exit.md (both addenda) and m2-layout.md. The layout bone ("M4 layout note, slots and plan text") applies these fixes.

## Where the plan's M4 text contradicts M0-M2 or the code

1. **Retry of an unknown outcome: the plan says two things, the code a third.**
   - 9.3: "nothing is retried automatically unless the method is `GET` or `HEAD`."
   - 16.1 change 5: "no automatic retry when the outcome is unknown."
   - Code: `crates/teapot-engine/src/replay/outcome.rs` says `Outcome::Unknown` is "Never retried".
   Change 9.3 to: "An unknown outcome is never retried by `flows replay`, `requests send` or a macro step. A job (crawl, and later scan) may send a `GET` or `HEAD` once more, as a new flow linked to the first. Nothing else is ever retried." Make 16.1 say the same (question 2).

2. **Refused job requests and "the job's budget".**
   9.1: "is refused as originated traffic ... and counted against the job's budget." M2 decided that a refused request never costs a unit (bn-3akz, m2-exit addendum). Change to: "is refused, listed in the job's result and counted in the job's refused total. It spends no pass unit and does not use the job's request budget; a job stops after `[jobs] max-refused` refusals (default 1,000) so a page cannot loop." (question 5)

3. **Jobs are an M4 thing, not an M5 one.** 11 gives "scan jobs" to M5 and says nothing about `jobs` for M4, but the crawl, `authz compare` and `macros run|verify` are jobs (budgets, stop, region, 7.2). The code has only seams (`JobId`, `WorkKind::Job` "scan, crawl: M4" in stop.rs, "Active jobs (M4)" in obs/status.rs). Add to 11 M4: "the `jobs` table, job regions and budgets, `jobs list|stop`, per-job listeners". The Jobs view stays M5 (question 10).

4. **The browser listener is not a job listener yet.** 6.3 and 9.1 describe the per-job listener as if it existed. What M1 built (bn-2bfz) is a listener per `teapot browser` session whose traffic is relayed; `ListenerRole::Job` appears only in tests. Add to 6.3: "`teapot browser`'s listener carries the user's browsing (relayed); a job's listener carries the job's traffic (originated). They share the own-traffic table; on a job listener a table host is refused even when the pass lists it."

5. **HTML parsing.** 5.3 lists `html5ever` via `scraper`, and Misc lists `url` and `publicsuffix`; none is in the workspace. M3 moved "HTML query by CSS selector" to M5, but M4's crawler and correlation (hidden form fields) need a parser. Change 5.3 and the M3 decision: "`scraper` and `url` arrive in M4 in teapot-core, with a fuzz target; `t.html` in Lua stays M5."

6. **Login macros and credential values.** 9.3: "`sessions capture` ... stores the request as the login macro". The login request carries the password, and 13 says "Macros ... never contain credential values". Add to 9.3 and 9.8: "credential values are kept in project.db (`session_secrets`) and macros refer to them by name (`{{secret:alice.password}}`); a macro file with a literal sensitive value is refused on load."

7. **`sessions use` against "no hidden state".** 7.1 lists `sessions ... use`, and 7.2 says "Nothing depends on a previous command's environment." Define `use` in 9.3: it sets a project default in config.toml (`[sessions] default`), visible in `config list`, the TUI header and every sending command's output; `--session` overrides (question 4).

8. **Where a session applies.** 6.5 puts "session application" at the start of the request body phase for every request, while 6.5 also says a request changed by a session is originated. It does not say whether relayed browser traffic gets a session. Add: "A session applies only to traffic teapot originates and to job-listener traffic; relayed traffic is not edited by a session." (question 3)

9. **Sessions in the crawl browser.** 9.1 says the crawler "uses a named session if given" but not how for the browser. Editing the browser's requests on the job listener would fight its own cookie jar. Add to 9.1: "the session's cookies are put into the browser with CDP `Network.setCookie` before the first navigation; responses on the job listener are learned into the session as usual."

10. **Challenge handling in jobs is M6.** 9.4 "Clearance" says "In jobs ... a challenge pauses the job, the built-in Chromium driver ... loads the challenged URL ... and the job resumes", and "teapot switches that host to `impersonate`". Plan 11 puts the impersonate backend and clearance capture in M6. Add "(M6)" to both sentences, and state the M4 behaviour: "the flow is tagged, the job counts the host as blocked, and after three consecutive challenges stops work on that host."

11. **The CDP client is in the product already.** 9.1 still reads as if CDP had only been tried in spike 5. `crates/teapot-engine/src/browser/cdp.rs` (createTarget, attach with flatten, navigate, load event, evaluate, close) shipped in M1. Say so, and say that M4 adds `Network`, DOM queries and input on top of it.

12. **POST forms in the HTTP crawl.** 9.1: "Follows links, forms (submitted with typed dummy values)". On the testbed and any real app, a POST form is an action: an order, a message, a profile change. That conflicts with the 16.1 reasoning on repeated actions. Change to "GET forms submitted with typed dummy values; POST forms only with `--forms all`" (question 1).

13. **Upstream proxy and the pass.** 9.5 says teapot checks the real target through a proxy. It does not say whether the proxy's own address must be on the pass, yet teapot opens a TCP connection to it and playpen needs it listed. Add the rule from question 6.

14. **The testbed's routing.** This is not plan text, but it shapes the M4 testbed bones. routes.rs says "Every path is exact (no prefix matching)". Part 2 needs path parameters for the IDOR and for shape deduplication (`/app/api/orders/{id}`). The groundwork bone adds a routed `/app/` group and leaves the exact table as it is.

15. **bn-2803 against the M4 exit.** 9.5 makes enforcement the default once playpen is found. playpen refuses a loopback destination, so every testbed pass stops the engine (m2-exit section 6). The M2 sessions ran unenforced only because playpen was not on `PATH`. The M4 exit needs bn-2803 fixed, or a recorded "unenforced" run.

## Open questions for the lead, each with the default the bones follow

1. **POST forms in the HTTP crawl.** Default: GET forms on, POST forms off unless `--forms all`. Reason: a crawler that submits checkout or profile forms with dummy values repeats real actions, and the act-then-drop case shows an unknown outcome cannot be undone. This stays shallow, as 9.1 wants for v1.
2. **Retrying an unknown outcome on GET or HEAD.** Default: only jobs retry, only once, only GET and HEAD, as a new linked flow. `flows replay`, `requests send` and macro steps never retry. Reason: when an operator replays, the operator decides; a crawl that loses one GET to a timeout should not lose the page.
3. **Sessions on relayed traffic.** Default: no. A session applies to originated and job-listener traffic only. Reason: editing the operator's own browser traffic makes it originated (scope and pass), which surprises people, and the browser already has its own cookies.
4. **`sessions use`.** Default: it sets a project default in config.toml, shown in every output and in the header. Help tells agents to pass `--session`. Reason: this keeps "no hidden state" true in the sense that matters, since the default is declared and visible, while the TUI and a person get a default.
5. **Refused requests and job budgets.** Default: refusals cost no unit and no request budget, have their own cap (`max-refused`, 1,000), and are listed in the result. Reason: this follows the M2 rule that a refusal never costs a unit, and a page that fires 500 third-party beacons should not end an authenticated crawl.
6. **Upstream proxy address under a pass.** Default: with a pass attached, the proxy's address must also be permitted (a destination like any other), and the target is still checked by address and name. Credentials come only from `TEAPOT_UPSTREAM_PROXY_AUTH`. Reason: playpen needs it listed anyway, so teapot and the kernel agree; credentials never touch config.toml (13).
7. **Masking in `params list` and `sitemap show`.** Default: sensitive values (cookies, Authorization, configured fields, secret formats) are masked; `--values` shows them. Reason: these lists get pasted into agent transcripts and issue trackers, while the store itself stays complete (6.6).
8. **Non-GET methods in `authz compare`.** Default: GET and HEAD only; `--methods all --yes` (level 2) with the count of state-changing sends shown. Reason: an access-control test of `DELETE /users/7` as another user really deletes.
9. **Reverse mode and the client's TLS.** Default: the listener peeks and serves both. TLS is intercepted with a leaf for the target name, plain HTTP is served plain, and `Location` is not rewritten. Reason: the peek exists already (6.3 step 1), and rewriting redirects silently changes what the target said.
10. **Jobs view.** Default: it stays M5. M4 shows a `jobs: N` count in the header that opens `crawl status`. Reason: the plan places the view in M5 with scan and fuzz, and a crawl needs only progress, not a table.
11. **Moving bn-1nz3 and bn-2803 into M4.** Default: yes, re-parent both and block the browser crawl and the exit on them. Reason: an unattended crawl that fails 1 launch in 13 is not shippable, and the exit runs on a loopback testbed.
12. **Lua-computed macro values (`compute`).** Default: in M4, through a Lua-defined command (M3's `t.command`), with no new Lua API. Reason: M3 lands first and the runner only calls the registry. Deferring it would mean a second runner change in M5.
13. **Lua challenge signatures.** Default: data only (`t.challenge.signature{...}`), compiled to the Rust matcher. No Lua runs per flow. Reason: plan 8 keeps Lua off the hot path where Rust can decide.

## Checked and found consistent (no change)

- `StageSlot::Session` exists in the order 6.5 gives (request first, response last).
- `Origin::Crawl` and `ListenerRole::Job(Origin)` exist; every crawl flow can carry origin `crawl`.
- Unknown outcomes are recorded as 14 needs (`outcome-unknown` tag, never retried by replay).
- The browser flag list, profile handling (crashpad via redirected `XDG_CONFIG_HOME`/`HOME`), display clearing and own-traffic refusal match bn-160's spike 5 facts.
