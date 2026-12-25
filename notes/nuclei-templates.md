# Nuclei templates: the format, and the part teapot takes first

For plan 9.10 (bn-2ziev). Read on 2026-12-25 from the source, and counted over the
public collection by a script that parses the files. No template was run.

| Source | Revision | Licence |
|---|---|---|
| `projectdiscovery/nuclei` | `464f8b023c382b9c049a5207cae340450b8bc94f` (v3.11.1) | MIT |
| `projectdiscovery/dsl`, the expression functions | v0.10.0, `697576f5f1aca38fff2b11b4549ea0b861334071` | MIT |
| `projectdiscovery/nuclei-templates` | `53e4a92a7ab55764f87160e70c2a76ed7804247b` | MIT |

The format has no version number. `nuclei-jsonschema.json` in the first repository is
its schema; name a revision when you compare.

**Licence.** We read files that the user has and ship none, so nothing of the
collection goes into our notices. If we ever copy a template, also as a test fixture,
its MIT notice comes with it: write our own fixtures. No Nuclei code is used.

## The format

- **Top level:** `id`, `info` (`name`, `author`, `severity`, `description`, `reference`,
  `tags`, `classification`, `remediation`, `metadata`), one list per protocol (`http`,
  formerly `requests`), `variables`, `constants`, `flow`, `self-contained`,
  `workflows`. The last line can be a signature (`# digest:`), a comment to us.
- **HTTP request:** `method`, `path`, `headers`, `body`; or `raw`, whole requests as
  text, which may begin with `@Host:`, `@tls-sni:`, `@timeout:` or `@once`. `payloads`
  are lists or file names, combined by `attack` (`batteringram`, `pitchfork`,
  `clusterbomb`). Redirects are not followed unless `redirects` or `host-redirects`
  says so. Cookies are kept between the requests of a template.
- **Matchers:** `status`, `size`, `word`, `regex`, `binary`, `dsl`, `xpath`, `llm`, with
  `part` (default `body`), `condition` (default `or`), `negative`, `case-insensitive`,
  `internal`; `matchers-condition` joins them (default `or`).
- **Extractors:** `regex` with `group`, `kval`, `json` (a jq expression), `xpath`,
  `dsl`, `llm`. An `internal` one gives a later request its value.
- **Placeholders** `{{…}}` hold a variable or an expression: `BaseURL`, `RootURL`,
  `Hostname`, `Host`, `Port`, `Path`, `File`, `Scheme`; the template's own variables,
  payloads and extracted values; `randstr`; `interactsh-url` for out-of-band. `body_2`
  is the body of the second request.
- **`flow`** is JavaScript that decides which request runs next. Nearly all of it is
  `http(1) && http(2)`.

## What we support first

A template is supported only if every construct in it is on this list. An unknown key,
function, variable or value is a reason, never a warning. **A template with a reason is
skipped whole and counted; it is never half run.** This is decided when it is loaded,
before any request.

- `http` (and `requests`) with `path` or `raw`; several requests and several blocks.
- `variables`; `payloads` as lists or as files inside the given directory; the three
  attack modes.
- The matchers `status`, `size`, `word`, `regex`, `binary`, `dsl`; the extractors
  `regex`, `kval`, `dsl`, and `json` if it is a plain path (`.data[0].id`).
- Redirect keys, `stop-at-first-match`, `max-size`, `cookie-reuse`, `disable-cookie`,
  `req-condition`, `read-all`. `threads` is read and ignored: our own limits hold.
- Expressions: `==`, `!=`, `<`, `>`, `<=`, `>=`, `&&`, `||`, `!`, `+`, `-`, `*`, `%`,
  brackets, and 54 functions for text, encoding, hashes and random values, led by
  `contains`, `contains_all`, `tolower`, `compare_versions`, `contains_any`, `concat`,
  `regex`, `base64`, `md5`.
- **`flow` if it is only `http(N)`, `&&`, `||`, `!` and brackets.** Not in plan 9.10, but
  it is the cheapest gain there is.

### How many that is

`http/` holds 12,473 of the 14,932 templates.

| Subset | Templates | Of `http/` |
|---|---|---|
| Plan 9.10 as written | 8,790 | 70.5% |
| and simple `flow` | 9,712 | 77.9% |
| and out-of-band placeholders | 10,175 | 81.6% |

So the plan's subset is the right one, with `flow` added: 922 templates for a parser of
one line. The next after that is a value from the user, `--var username=…`: up to 528
more, WordPress for the most part. Everything else brings fewer than 50 each, but for
timing (312). Of the 9,712, 1,720 send something other than GET, HEAD or OPTIONS, 278
need a payload file, and 3,790 are of severity `info`.

These are upper bounds. The script looks at names of constructs, not at every value.
`teapot templates list` (bn-2c0uw), which reads every value, supports 10,129 of the same
collection, out-of-band ones included: 46 fewer in all. 32 of them send a request to a
place that only a run can tell, mostly a path that an extractor took from an answer
(`GET {{upload_path}}`, which could as well be `https://other.example/`). More name another
host than the script saw, and nested placeholders, `http()` and `{{BaseURL}}:8080` bring a
few back. One is `credentials-disclosure`, whose 700 patterns alone took 5 s to compile:
that is over the budget for one template. The whole collection takes 3 s.

### What is left out, and why

2,298 of `http/` remain, each counted under its first reason:

| Templates | Reason |
|---|---|
| 938 | `self-contained`: it goes to hosts it names itself, not to the target. 679 look a user name up at public sites. |
| 601 | Needs a value from the user, or a variable nobody defines. |
| 370 | Timing: a matcher on `duration`, or `@timeout`. Our rule for delays is stricter than one slow answer (plan 9.2), so these wait for a mapping onto the timing lane. |
| 98 | `flow` with a real script. We run no JavaScript. |
| 60 | A request for another host: `@Host`, a fixed `Host`, a path that is not on the target. |
| 53 | jq beyond a path, or XPath. |
| 52 | `unsafe`: malformed requests, sent as they are. For the smuggling tools, not for a mass check. |
| 42 | A function we do not have: Java gadgets, JWT, `wait_for`, `zip`. |
| 36 | A regular expression that Rust's engine refuses: an unescaped `{`, or over 1 MiB compiled. |
| 24 | Another protocol besides `http`. |
| 24 | Rare keys: `skip-variables-check`, digest login, `iterate-all`, `@once`, `@tls-sni`. |

The other folders (`dns`, `file`, `network`, `ssl`, `headless`, `code`, `javascript`,
`cloud`, `workflows`, `dast`; 2,459) are other protocols, local programs, or fuzzing
rules, which our scanner replaces. `global-matchers`, `race`, `pipeline`, `signature`,
`constants`, `# !include:` and `llm` are reasons too.

## What maps onto what teapot has

| Template | teapot |
|---|---|
| Raw request | the replay path (`replay/raw.rs`), which checks every host that the bytes name |
| Path request | a plain send of the same path, from the target's URL |
| `status`, `word`, `regex` | the operations exist in the filter and in `t.util`; the engine calls them, no Lua is generated |
| Payload lists and files | `core::fuzz::payloads`: 100,000 lines, 64 MiB, 4 KiB a line. One list is longer (100,561 WordPress plugins): unsupported, not cut |
| Values between requests, cookies | the variables and the jar of a macro run |
| `{{interactsh-url}}` | one label from `oob`; `interactsh_protocol`, `_request` and `_ip` from the interaction. Without `[oob]` the template is not planned, like `ssrf.oob` |
| `# digest:` | nothing: we do not say that a template is trusted |

**No counterpart yet:** the expression evaluator, `flow`, `compare_versions`, `mmh3`
(favicon hashes), `size` and `binary` matchers, `kval`, and one answer shared by
templates that send the same request.

The last matters. The 9,712 templates hold 13,954 requests before payloads. 9,254 of
these are plain GETs, but only 5,810 different ones, and 2,583 ask for the front page.
Sending each once saves a quarter. Even so one host takes over 10,000 requests, the
default `jobs.max-requests`, so a run needs `--tags`, `--severity` or a path.

**The rules of any check of ours hold:** scope and the pass for every request, redirects
included; the job's rate, `--max-requests` and `--max-time`, and the pass's ceiling;
`--methods all --yes` before anything but GET and HEAD is sent, with those templates
counted as skipped for their method, not as unsupported; a dry run with the
number of requests.

**IDs.** A check ID is `<family>.<name>` in lower case, and 5,005 templates have capitals
in theirs. So `CVE-2021-44228` becomes `nuclei.cve-2021-44228`, `_` becomes `-`, and the
finding keeps the original. One pair is the same after that (`ws-ftp-ssh-detect`): the
second is unsupported.

## The YAML parser

`saphyr-parser` 0.4.1, in the tree since `api import`. Only its events are used, under
the budget of `core::api_doc`, which counts before it builds. It read all 14,932 files.
The largest needs of the collection, and our limits:

| | Collection | Limit |
|---|---|---|
| File size | 99% under 6 KB; 3 files over 256 KiB | 512 KiB |
| Nesting | 9 | 32 |
| Values | 99% under 170 | 50,000 |
| One string | 206 KB | 256 KiB |
| Aliases | none in any file | refused |
| Files, folder depth | 14,932 | 50,000 files, 16 levels |

Two WordPress lists (1.2 and 10 MB) are over the size and are counted as too large. Read
each value from its text and not as a number: `words: [1.10]` means `1.10`. A key given
twice, a second document and a tag make the file unsupported.

**Listing** reads no file outside the given directory and opens no connection. Links are
not followed, in the given path neither: a collection can bring the link itself. A payload file is found from the top of the checkout
(`helpers/wordlists/…`), so with `templates run ~/nuclei-templates/http/` those 278 are
unsupported ("payload file outside the directory"). Give the checkout itself and choose
with a path or a tag.

## A template is hostile input

| What it could try | What answers it |
|---|---|
| Read a file: a payload path with `..` or absolute, a link, `# !include:` | Opened under the directory only, no links, `.teapot` refused; includes unsupported |
| Reach another host: `@Host`, an absolute path, `Host:`, a redirect, `self-contained` | Unsupported when loaded; scope and the pass at every send and hop |
| Reach another host with a value: `GET {{v}}`, `{{BaseURL}};@other.example` | Every value that the template gives is put in, and after the authority only `/`, `?`, `#`, a port or the end may follow; what only a run can tell is unsupported (`nuclei::place`) |
| Add a header with a value: `v` is `ok\r\nHost: other.example` in `X-Note: {{v}}` | No value that the template gives may have a line break or control character in the head, joined to others neither, and no function that can make one may stand there (`Signs` of each in `nuclei::expr::FUNCTIONS`); the sender checks extracted values and payload files (bn-2qz61) |
| Take what it extracted elsewhere | Same gate: a request goes to the target or not at all |
| Flood: large lists, `clusterbomb` over several, many requests | The product is counted before the first send; over the job's budget it is refused, not cut |
| Burn CPU with a regular expression | Rust's engine is linear in the text; 1 MiB compiled; bodies are read up to the check's 1 MiB |
| Burn CPU with compiling them: thousands, or `(?i)[\S&&a]`, which takes 4 ms and is tiny | A budget for the patterns of a template, reckoned before each is compiled (`nuclei::pattern`), and one for the call |
| Burn CPU or memory with expressions: `repeat`, `replace`, nested calls | **New bounds needed:** 1 MiB for a value, 64 levels, a step count for each template |
| Change data on the target: POST, DELETE | `--methods all --yes`; the dry run shows how many |
| Change data with a GET | Nothing detects that. The guide has to say it: read what you run |
| Run code: `code`, `javascript`, `flow` scripts, `headless` | Not supported; there is no interpreter for them |
| Forge output: control characters in names or tags | Escaped and cut like any foreign text |
| Copy a secret from an answer into a finding | Extracted values are masked as in other findings |

## In which order to build

1. Load, judge and list (bn-2c0uw), with the reasons above. It gives the real numbers
   without one request.
2. Expressions with their bounds, matchers and extractors, tested without a network.
3. Requests: path and raw, simple `flow`, one answer for equal requests.
4. Payloads and attack modes, then out-of-band, then `--var`.
