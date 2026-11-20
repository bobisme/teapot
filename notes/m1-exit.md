# M1 exit: the three demonstrations

Recorded on 2026-11-20 with the release build of `main` at `dcb38f0` (the
merge of bn-2bfz), on the development machine (Linux 7.2.8, x86_64). The
project and every teapot directory were scratch directories; the browser was
Playwright's Chrome for Testing 147.0.7727.15, found by teapot itself.

Plan 11 asks for three things. All three were shown. What they turned up is
at the end, with the bones filed.

## 1. Browse a real site through `teapot browser`, with a live event stream

Commands, in a new project:

```
teapot projects init
teapot proxy start --detach
teapot browser --headless https://example.com --json
teapot browser --headless http://127.0.0.1:18931/ --timeout 20 --json
teapot flows list
```

The second page is a loopback page that opens an `EventSource` to
`/events`, which sends one event every half second.

Result:

```
7  POST  accounts.google.com  /ListAccounts  -    -      -             -
6  GET   127.0.0.1            /favicon.ico   200  226    html          0ms
5  GET   127.0.0.1            /events        200  -      event-stream  -
4  GET   127.0.0.1            /              200  226    html          0ms
3  GET   example.com          /s.js          200  1.3kb  js            18ms
2  POST  accounts.google.com  /ListAccounts  -    -      -             -
1  GET   example.com          /              200  334    html          54ms
```

- `https://example.com/` loaded with no certificate error through TLS
  interception; the CA is trusted by key pin for the throwaway profile only.
- The browser was pointed at its own listener (`--proxy-server` on a
  session port, not the main `127.0.0.1:8080`).
- Flows 2 and 7 are Chromium's own account check. They were refused by the
  browser listener, recorded with the tag `browser-own`, and never sent.
- The event stream (flow 5) was relayed while open and ended `interrupted`
  ("the client went away") when the headless browser closed.
- A second stream read with `teapot run -- curl -m 3 .../events` (flow 37)
  shows the body: six events, 174 bytes, `capture: interrupted`, each event
  delivered to curl as it was sent.
- No profile directory and no browser process was left after either run.

## 2. An agent lists, reads and exports the session from help alone

A small model (Claude Haiku) was given the path of the binary and nothing
else: no source, no documents. It was asked to list the flows, find and
read the event stream, find what teapot refused, export one request as curl
and the whole session as HAR.

It ran 15 teapot commands. None failed. It used `--help` on `teapot`,
`flows`, `flows show` and `flows export`, and `--json` for everything it
parsed. It did not need `guide` or `schema`.

- Listed 36 flows and the three hosts correctly.
- Found both event-stream flows by content type, and both refused flows
  with their reason text.
- Exported flow 1 as a curl command, and the session as a HAR file:
  36 entries, 97,734 bytes, mode `0600`, redacted by default.

Where it had to guess is listed under "Found" below (bn-1hb9).

## 3. Kill the engine mid-capture, restart, verify

With the engine capturing a loop of requests and one open event stream:

```
kill -9 <engine pid>
teapot proxy status          # running false
teapot projects verify       # clean true, exit 0
teapot proxy start --detach
teapot run -- curl ...       # 200, captured as the next flow id
teapot proxy stop
teapot projects verify       # clean true
```

- 35 flows had been captured when the engine was killed. All 35 were
  present afterwards; the next flow took id 36.
- `projects verify` was clean straight after the kill and again after the
  restart and a clean stop: no problems, no temporary files.
- The stream that was open at the kill (flow 8) is marked `interrupted`.
- No engine, browser or child process was left.

## Found, and where it went

Fixed before M1 closed (each found by an M1 test suite or run, each with
its own bone): tunnels outliving the pass window (bn-2iq), off-pass flows
not tagged and non-canonical host spellings (bn-nto), WAL growth under
capture (bn-1rq), slow text search (bn-qui), early answers during an upload
(bn-22q, bn-1mko), control connections closed before the final reply
(bn-e4pn), Node going around the proxy under `teapot run` and three browser
launch defects (bn-3mn), Chromium's own requests relayed to the internet
(bn-2bfz).

Filed for M2 from these demonstrations:

- **bn-2xer** A streamed body cannot be read while its flow is live, and is
  lost if the engine is killed mid-stream (flow 8 above has no body). A
  stream that ends with no body bytes is stored as having no body (flow 5).
- **bn-1hb9** Agent-trial findings: `flows show` says nothing when there is
  no body; a refused flow has no marker except its error text; the filter
  language has no `state:` field; `flows export` has no `--all`; the
  browser-own refusal's fix text contradicts itself; duplicate display
  fields in list JSON.
- **bn-3uzt** `doctor` does not detect a control-socket path that is too
  long (the engine refuses to start and points at `doctor`), and its text
  output is over 600 columns wide.

Filed for M2 earlier in M1: cheaper text index (bn-3m0n), exact
`request_sent` over TLS after a cut write (bn-ude1), sweep of a profile
left by a killed enforced engine.

Known limits carried into M2, stated in the benchmark note
(`notes/m1-storage-benchmark.md`): under a sustained burst the search index
falls behind capture by design and drains at about 1,440 flows/s
afterwards; searches stay correct meanwhile.
