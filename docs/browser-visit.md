# Browser visit

`teapot browser visit` loads one page in a fresh browser as a session, runs a
few actions, and reports what the page's scripts called. It is the victim
browser of a stored-script check: plant a payload as one user, then visit
the page as another and see whether the payload ran, in which context.

```text
$ teapot browser visit https://app.example.test/board/7 --session alice \
    --action click=#show --action wait=500 \
    --binding s1 --call probe-token --json
```

It needs a running engine (`teapot proxy start`) and a Chromium.

```sh
teapot browser visit --help
```

## What it does

- **A fresh browser.** A headless Chromium with its sandbox always on and a
  fresh profile, removed at the end. A browser whose sandbox teapot cannot
  verify ends before it reaches the target (`browser-sandbox-off`).
- **No credential in the browser.** Every request goes through a proxy
  listener of the visit's job. The listener applies the session
  (`--session`, or the project default) to each request; the browser is
  given no cookie and no header. Every `Set-Cookie` (and `Set-Cookie2`) of
  a response is removed before the browser gets it, whatever the session,
  so `document.cookie` on the page is always empty. It is removed as the
  head is written to the browser, after every rule, Lua hook and intercept
  edit, on every kind of answer: a page, a redirect, a fetch, a frame, an
  interim `1xx`, a WebSocket handshake (`101`) and a reply teapot makes
  itself. A named session learns
  them first: a rotated session cookie, and any other cookie the site sets,
  is applied by the listener to the visit's later requests, so the site
  keeps working. With `anon` or `none` nothing learns them, so the site
  sees no cookie it set during the visit. The flow keeps the response as
  the origin sent it, tagged `visit-cookies-withheld`;
  `cookies_withheld` counts those responses.
- **Every request is a flow.** Each one is judged by scope and the pass and
  kept as a flow of the project with the job's ID (`flows` in the result).
- **One origin.** A request outside the first URL's origin (scheme, host and
  port) is refused before any dial and recorded with the reason
  `visit-off-origin`: a cross-origin image, script or frame, a redirect to
  another host, `https` on the same host. A tunnel (`CONNECT`, which
  Chromium also uses for a `ws://` WebSocket) to the origin's host and port
  is let through, and each request inside it is judged with its own
  scheme. `navigate=` actions must stay on the origin; a URL off it is
  refused before the visit starts.
- **Actions**, at most 8, after the first page: `click=SELECTOR` (CSS, at
  most 256 bytes; a trusted mouse click at the element's centre),
  `wait=MS` (1 to 5000) and `navigate=URL`. Each is reported as
  `performed`, `failed` (with the error) or `not-run`.
- **Dialogs.** `alert`, `confirm` and `prompt` are dismissed at once and
  listed; they never block the visit.
- **A bound.** The whole visit ends by `--timeout` (default 60 s, at most
  120 s).

Unlike a crawl, a visit has no avoid list and no wire check: it is a user
loading a page, so the page's own scripts may send what they send, within
the origin, the scope and the pass.

## The sentinel binding

`--binding NAME` installs a DevTools binding (`window.NAME(arg)`) before the
first page loads, in the page's world and in teapot's own isolated world.
Each call is reported with the context the **browser** reports for it, never
what the page says:

| Field | What it is |
|---|---|
| `arg` | the argument, cut to `--max-arg-bytes` (default 1024, at most 8192); `arg_bytes` is its full length, `arg_cut` says it was cut |
| `world` | `page` for the page's own scripts (the frame's main world), `verifier` for teapot's isolated world, `unknown` for any other context (an extension or a world the page cannot make) |
| `origin` | the calling context's origin, as the browser created it |
| `frame_url` | the URL of the calling frame (recorded: credentials removed) |
| `top` | whether the frame is the top frame |
| `at`, `at_ms` | when teapot received it (RFC 3339), and milliseconds since the visit started |
| `seq` | its order among all calls |

`--call ARG` calls the binding once from teapot's isolated world after the
actions; `verifier_call.arrived` says whether it was received. A call that
says `verifier` came from teapot: page script cannot reach the isolated
world. Calls past `--max-calls` (default 32, at most 256) are counted
(`calls_total`, `caps.calls_dropped`), not kept; `caps.reached` is true when
any cap dropped or cut something.

## The result

```json
{
  "visit": {
    "job": 12, "state": "completed",
    "url": "http://app.example.test/board", "origin": "http://app.example.test",
    "session": {"name": "alice", "source": "flag"},
    "binding": "s1",
    "actions": [
      {"index": 0, "action": "navigate", "value": "http://app.example.test/board", "status": "performed", "loaded": true},
      {"index": 1, "action": "click", "value": "#show", "status": "performed"},
      {"index": 2, "action": "wait", "value": "500", "status": "performed"}
    ],
    "verifier_call": {"status": "performed", "arrived": true},
    "calls": [
      {"seq": 1, "arg": "page-load", "arg_bytes": 9, "arg_cut": false, "world": "page",
       "origin": "http://app.example.test", "frame_url": "http://app.example.test/board",
       "top": true, "at": "2026-12-18T00:24:22.408393719Z", "at_ms": 60},
      {"seq": 4, "arg": "probe-token", "arg_bytes": 11, "arg_cut": false, "world": "verifier",
       "origin": "http://app.example.test", "frame_url": "http://app.example.test/board",
       "top": true, "at": "2026-12-18T00:24:22.912000000Z", "at_ms": 564}
    ],
    "calls_total": 4,
    "dialogs": [{"kind": "alert", "message": "hello", "url": "http://app.example.test/board", "at": "..."}],
    "dialogs_total": 1,
    "flows": [301, 302, 303], "flows_total": 3,
    "refused": [{"reason": "visit-off-origin", "what": "GET http://cdn.example.net/pixel.png"}],
    "refused_total": 1, "off_origin": 1, "own_traffic": 0, "requests": 2, "cookies_withheld": 1,
    "caps": {"max_calls": 32, "max_arg_bytes": 1024, "calls_dropped": 0, "args_cut": 0,
             "dialogs_dropped": 0, "flows_dropped": 0, "reached": false},
    "browser": {"executable": "...", "found_by": "playwright", "cleaned_up": true,
                "sandbox": {"verified": true, "detail": "3 renderer(s), every one under seccomp mode 2 (filter)"}},
    "started": "2026-12-18T00:24:22.100000000Z", "ended": "2026-12-18T00:24:23.400000000Z"
  }
}
```

A visit that failed part way (`state: failed`, with `reason` and `message`)
still answers its report: the actions done, the flows and the calls are the
evidence either way.

## A job

A visit is a job of kind `browser-visit`. The command blocks until it ends;
`jobs list` shows it while it runs, `jobs stop` ends it (`state: stopped`,
the remaining actions `not-run`), and its report is the job's stored result
(`jobs show`). `--ref` and `--run` make it a referenced job, as for other
jobs.

## Isolation

The flows and the report live in the visit's project only. Another project
(a worker's exploration project, say) cannot list or show the visit's flows,
its job or its calls.
