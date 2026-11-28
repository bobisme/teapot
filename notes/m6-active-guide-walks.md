# M6 active guide walks

Date: 2026-11-28. Bone: `bn-3nbn`.

These walks used only the bundled loopback testbed and demo. They did not contact an external target and do not qualify an installed package or the separate HTTP/2 wire-transport exit.

## Artifact

- Source: `b28f79fbaf0fc84dc87c74b5283a2bcd164a7735` (clean workspace before this evidence note).
- Build: `cargo build --locked -p teapot --features impersonate`.
- Binary: `target/debug/teapot`, 275435576 bytes.
- SHA-256: `866002c6dfde3c84bc56db033e128127607862c7cffb4bdd9e4f0c9e3981f929`.
- `teapot version --json`: version 0.1.0, debug profile, protocol 2, x86_64 Linux, `features.impersonate=true`.
- Main later advanced through TUI, documentation and packaging changes to `941613e979b4`. The published guide command rows used here are unchanged there, and current `docs/protocols.md`/`docs/limits.md` now describe the live WebSocket commands. The results below still belong to the exact artifact above, not the later tree.

## WebSocket guide

Setup was `teapot demo --print-url --json --no-enforce`, which printed project `/home/bob/.local/share/teapot/demo-1`, origin `http://127.0.0.1:35543`, and proxy `127.0.0.1:39717`. Raw Node clients made HTTP/1.1 WebSocket upgrades through that proxy to the bundled `/ws` echo fixture. No external address was used.

The printed guide commands ran with `--project /home/bob/.local/share/teapot/demo-1` added:

- `teapot intercept ws rules add - --direction client-to-server --opcode text --name commands` added rule `commands` with filter `in:scope`.
- Queue 1 exposed no payload in `queue list`, `queue show 1 --json` showed `guide-forward`, and `forward 1` returned `decision=forwarded`.
- Queue 2 held `guide-drop`; `drop 2` returned `decision=dropped`.
- Queue 3 held `guide-edit`; `edit 3 --text replacement` returned `decision=edited`. `flows ws show @last 0 --json` recorded `payload=replacement`, `received_payload=guide-edit`, and `provenance=edited`; the echo was recorded server-to-client.
- `flows ws send @last --text ping --to server --dry-run` returned `status=would-send` and said nothing was enqueued. The `--yes` form returned `status=sent`, `bytes=4`.
- For the refusal witness, both demo scope entries (`http://127.0.0.1:35543` and `127.0.0.1`) were removed and `scope list --json` confirmed `scope=[]`. A fresh unchanged relayed loopback WebSocket was allowed. `flows ws send @last --text refused --to server --yes` then exited 4 with `reason=out-of-scope`, named destination `127.0.0.1`, and sent nothing. The demo origin scope was restored afterward.

Result: pass. Pause, inspect, unchanged forward, drop, edit, in-scope dry/live injection, and out-of-scope refusal all ran against live loopback connections.

## Demo guide

`teapot demo --reset --print-url --json --no-enforce` printed project `/home/bob/.local/share/teapot/demo-1`, origin `http://127.0.0.1:46635`, and proxy `127.0.0.1:37825`. Curl used `--noproxy '' -x http://127.0.0.1:37825`; all other commands used that project explicitly.

- The login page returned CSRF token `csrf-0001`. The printed login POST paused as queue 1. `intercept queue resume 1 --set form:next=/app/messages` returned `decision=edited`; the response was 302 to `/app/messages` and set local demo cookie `sid=sess-0001`.
- Order flow 3 returned 200. `flows replay 3 --set 'json:items[0].qty=-1'` created flow 4, returned 500, and reported `status changed` with body similarity 0.0645.
- The deterministic IDOR capture was flow 5. `authz compare ... --reference bob --sessions bob,anon --wait` sent three requests and stored one `same` row with surprise `public`; `authz matrix` displayed `Sp` for anonymous.
- The XSS seed was flow 9. The printed `scan start URL --wait --yes` completed job 2: one endpoint, eight points, 46 work items, 247 requests, zero blocked and zero errors. It recorded no new finding; earlier passive findings and the later race finding still made the printed show/export steps executable.
- Coupon flow 257 was captured, `/app/_reset` was flow 258, and `flows race 257 --times 20 --once --yes` released 20 requests. All 20 succeeded, so it recorded new high-severity `race.condition` finding 7.
- `findings list` returned seven groups. `findings show 1` succeeded. `findings export --as markdown --output /tmp/bn-3nbn-report.md` wrote a mode-0600, redacted, 7360-byte report containing seven findings and 22 embedded evidence flows.
- A native PTY run of `teapot --project /home/bob/.local/share/teapot/demo-1 --tour` displayed `[x]` for all six checklist rows: intercept login, replay order, compare access, scan a form, race coupon, and read/export.
- `teapot proxy stop --project ... --json` stopped the demo engine, and the launcher exited successfully.

Result: pass. The printed exploit-reproduction sequence completed and the native tour observed every step.

## Bot-protection guide

The standalone bundled testbed was built from the same source with `cargo build --locked -p teapot-testbed`. Its SHA-256 was `f7f22900784c28b52aa4e4db8533034ed072d83b8854b39e58702fc59ca93003`; it printed `tls https://127.0.0.1:46209`. A temporary project at `/tmp/bn-3nbn-bot` pinned `localhost` to `127.0.0.1`. Its Hallpass granted only TCP `127.0.0.1:46209`, 64 requests, from 2026-11-28 through 2026-11-29. The detached engine reported that exact pass and digest, policy locked, no Playpen enforcement, and listener `127.0.0.1:37853`.

- Before scope, the printed dry-run substitution (`doctor --target https://localhost:46209/app/challenge/fingerprint --dry-run --json`) exited 4 `out-of-scope` without traffic and printed `scope add localhost`. After that exact fix, it reported one planned native GET and “nothing was sent or spent.”
- The live native diagnostic sent one GET, classified the 403 as Akamai, and advised impersonation or an owner allowlist.
- `--fingerprint-trial` sent exactly two bounded GETs. Native and the Chrome-profile impersonation backend were both challenged as Akamai, truthfully producing `clearance-needed` and the local `teapot browser` command; the fixture is intentionally a stricter browser-shape gate than this profile satisfies.
- `flows list tag:doctor-target --json` returned the three recorded local diagnostic flows. The IP-literal substitution initially refused because only `localhost` was scoped. After adding the literal loopback address, it sent one native request and reported that impersonation was not planned because it needs a hostname pinned only to loopback.
- The printed headed browser command could not open in this non-graphical worker (`reason=no-display`) and printed the exact `teapot browser --headless URL` fix. That advised form launched Playwright Chromium 147.0.7727.15, verified four sandboxed renderers at seccomp mode 2, navigated only the local clearance URL, refused one browser-owned service call, removed its private profile, and exited 0.
- A stronger job-solver witness used seeded challenged flow 9 and `scan start 9 --checks xss.reflected --max-requests 12 --max-time 120 --wait --yes`. The local sequence was: scan flow 10 = 403 challenge; Chromium solve flow 12 = 403; Chromium solve flow 13 = 200 with the host-, User-Agent-, TLS-fingerprint- and expiry-bound `teapot_clearance` cookie; scan retry flow 15 (`tag:retry:clearance`) = 200. Flow 13 recorded HTTP/2 browser headers and body `{"fixture":"clearance","passed":true}`. The job then stopped boundedly; its summary recorded one later `clearance-egress-mismatch` and one `connect-failed` refusal rather than treating them as findings.
- `flows list tag:challenge` and `flows list tag:clearance-solve` exposed the challenge and solve evidence as printed by the guide. Cleanup dropped the localhost clearance, reported `clearances=0`, `active_jobs=0`, `browser.listeners=[]`, found no process-owned profile directory, stopped the engine, and interrupted the standalone testbed.

Result: pass with an environment qualification. The fingerprint and contained browser-clearance paths ran end to end on loopback. The guide’s headed `teapot browser URL` step requires a graphical session; in this worker its printed `--headless` recovery was used. This does not qualify an installed package.

One diagnostic mismatch was a CLI defect: every `doctor` envelope’s general `pass` row said “no pass is configured,” while `proxy start/status` and the engine gate showed the valid bound Hallpass and its accounting. Source inspection found that the pass check re-resolved only the current command's flag, environment and project config, ignoring the pass snapshot already bound to the running `EngineCtx`. This workspace now makes the live doctor context carry the running gate's pass path and reports that it loads “bound to the running engine.”

The fix was reconciled onto main `3623cb0a5437`. Its exact focused unit regression passed (1 test, 1008 filtered). A current debug+impersonate binary (`9d111e0c133362f2326bf7cb8c7494061c9157fa23d20bac1eb72c56ab54b26a`) then started a loopback-only temporary engine with transient `--pass /tmp/bn-3nbn-doctor-live.pass.toml`; `proxy status` reported gate state `bound` and pass ID `bn-3nbn-doctor-live`, while `doctor --json` now reported `pass /tmp/bn-3nbn-doctor-live.pass.toml loads (bound to the running engine)`. The engine was stopped cleanly. This validates the narrow fix but does not rerun or replace the active-walk artifact qualification above.
