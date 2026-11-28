# M6 first-use UX trial (bn-pgc7)

Status: protocol frozen before the two independent testers saw the product.
The trial uses the installed `teapot` 0.1.0 release binary, not a workspace
build. It checks usability of the existing M6 release before M6.5 work.

## Boundaries

- Two fresh Codex-native testers receive only the task card below. They may
  read `teapot --help`, command help, `teapot guide`, schemas and the TUI's own
  help. They do not read source, repository docs, prior trial notes or Bones
  until after their trial ends.
- Use separate local projects under this workspace's ignored `target/ux-first-use/`.
  The only HTTP target is Teapot's bundled local demo. No external site,
  credential, or operator project is involved.
- The CLI tester starts with no project. The TUI tester gets a new local
  project with one benign imported flow, so the flow screens are exercisable.
- Limit each trial to 25 minutes or 30 attempted commands/key sequences. A
  loopback or terminal limitation is recorded as such, not blamed on the UI.
  Testers make no product-source edits, tracker changes or reviews.

## Task cards, fixed in advance

### CLI agent

1. Starting from `teapot --help`, find the recommended first-use path and
   create a project in the supplied directory.
2. Check whether the installation and project are ready. Start the bundled
   practice app and proxy, send one benign HTTP request through the proxy,
   and find the captured flow.
3. Inspect that flow as JSON and discover its command schema. Leave the local
   proxy and practice app stopped. State exactly where help, output or errors
   forced a guess or a detour.

### TUI agent

1. Launch Teapot's TUI on the supplied project without reading repository
   docs. Find on-screen help and identify the current project/proxy state.
2. Locate the preloaded flow; open its request and response, return to the
   flow list, and identify the available next action.
3. Find how to leave the TUI cleanly. State each key tried, what appeared on
   screen, and where navigation or status was ambiguous.

## Scoring, fixed in advance

For each task, record `completed`, `completed after detour`, `blocked by UI`,
or `blocked by environment`. For the categories below, score 0–3: 0 = cannot
proceed, 1 = repeated guessing or outside knowledge, 2 = one recoverable
detour, 3 = clear from in-product help and feedback.

| Category | What to judge |
|---|---|
| Discoverability | First command, topic or key found from product help |
| State visibility | Project, proxy, selection and current mode are apparent |
| Recovery | A wrong guess yields a usable correction without source/docs |
| Output clarity | CLI JSON/schema or TUI screen explains what happened |
| Navigation | Next step, back path and exit are apparent |

Capture elapsed time, number of commands/key sequences, help requests,
wrong guesses, exact error messages and the first blocking point. A finding
needs a reproducible command or key sequence, expected/actual behavior and
user impact. Check existing Bones before creating follow-ups. The trial is a
first-use sample, not a release-wide correctness or accessibility audit.

## Results

The installed `teapot version --json` reported 0.1.0, release profile and
control protocol 2. The two testers were fresh Codex-native agents with no
prior conversation or repository context. The rubric above was saved before
either agent was launched. Both used the installed binary and separate local
projects. Neither read repository docs or source during the trial.

| Trial | Time / attempts | Task 1 | Task 2 | Task 3 |
|---|---:|---|---|---|
| CLI, help and JSON | 1m55s / 24 commands | Completed | Completed after detour | Completed after detour |
| TUI, preloaded flow | 58s / 8 commands or key sequences | Completed after detour | Completed | Completed |

| Category (0–3) | CLI | TUI |
|---|---:|---:|
| Discoverability | 3 | 2 |
| State visibility | 2 | 2 |
| Recovery | 2 | 3 |
| Output clarity | 2 | 2 |
| Navigation | 3 | 3 |

### CLI path and detours

The tester used `teapot --help`, `teapot guide --help`, `teapot guide`,
`teapot guide start` and `teapot guide demo`; ran `doctor`, `version`,
`projects init/show/verify`; then ran `teapot demo --print-url --json` with
task-local XDG data and state directories. The first demo start failed because
the resulting control socket path was 131 bytes, above the 107-byte limit.
The error suggested `teapot doctor`; a follow-up `doctor --json` explicitly
reported the path limit and suggested a shorter `XDG_RUNTIME_DIR`. The tester
set one under `/tmp`, started the demo, and got a local app URL and proxy
address. A curl request through that proxy returned HTTP 200. The first
`flows list --json` omitted that runtime setting, causing `engine-unreachable`;
repeating it with the same setting found flow 1. `flows show 1 --json` and
`teapot schema flows show --json` succeeded. The proxy was stopped, and a
direct curl to the demo URL got connection refused. There were three help,
three guide and one schema calls, and no external traffic.

The different runtime directories between commands were a tester setup
mistake, and the long path came from our unusually deep isolated workspace.
The product's `doctor` gave a precise recovery step. These are recorded as
first-use friction, not as release failures or new tracker bugs.

The live `flows show 1 --json` result was reproduced after the trial. Its
`request_head` begins `GET http://127.0.0.1:35169/app/demo HTTP/1.1`, while
`request_sent_head` begins `GET /app/demo HTTP/1.1`; `Proxy-Connection` is also
absent from the latter. These are ordinary proxy forwarding changes, yet the
`request-changed` advice says a rule or script changed the request. The flow's
provenance is `relayed`. This creates a false audit hint (bn-1ucp).

### TUI path and observations

The tester read `teapot --help` and then guessed that bare `teapot --project
target/ux-first-use/tui/project` would open the TUI. It did. The header showed
`project`, `proxy :8081`, `intercept on`, `session: none`, `0 findings` and
`unbound`; an empty-scope prompt offered `S` to add the selected origin or
`X` to dismiss. `?` opened in-screen help, and two PageDown presses reached
detail navigation and quit. Escape closed help. The selected imported flow was
`GET http://127.0.0.1:45000/hello`, status 200. Tab displayed its response
(`HTTP/1.1 200 OK`, `Hello, world`); Shift+Tab returned to its request; the
flow list stayed visible. Help showed `r` to replay, `e` to edit and send and
`a` to scan. `q` exited with status 0. No traffic was sent from this project.

The top-level help presents `<COMMAND>` as required and never says the bare
invocation opens the TUI (bn-2ki5). `unbound` means that no pass is attached,
but this is not apparent from the header (bn-1skw). The 80-column detail pane
also wrapped a request line mid-word; this was minor in this task and remains
an observation rather than a new bone.

### Short human TUI walkthrough

Run `teapot demo` for the bundled practice app and guided tour. To open an
existing project, run `teapot --project /path/to/project` with no subcommand.
In the TUI, press `?` for help and PageDown to see later sections; Escape
closes help. Select a flow, use Tab and Shift+Tab to move between request and
response, and press `q` to quit. The header's `unbound` currently means no
pass is attached. The tour is a separate exercise; this trial only inspected
one imported flow.

### Decision and limits

The core first-use routes worked, so there is no evidence for replacing the
CLI/TUI workflow. Fix the three specific clarity defects before starting the
M6.5 layout work: bn-2ki5, bn-1ucp and bn-1skw block bn-204y. The trial was
one agent per interface, with a harmless loopback demo and one imported TUI
flow; it did not test a human operator, the full tour, accessibility, or the
M6.5 feature workflows.
