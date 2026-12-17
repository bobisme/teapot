# M6.5 exit record (release 1.1, version 0.2.0)

**M6.5 local release exit, 2026-12-16 (bn-1844).** "Release 1.1" is the
milestone name. The version is **0.2.0** and the tag will be `v0.2.0` (owner,
2026-12-16). This record qualifies the local Linux archive and its installed
binary. It does not tag, push or publish: the lead does that after review,
with the owner's approval. The plan's M6.5 entry is not marked done here.

The cross-feature suites and their world are in
[the qualification note](m6-5-qualification.md) (bn-23n5). This record adds
the installed archive, the tour on it, and the feature map.

## What is not in 0.2.0

- **bn-3v5y** (request bodies, HTTP/2, concurrency and streaming for the
  `impersonate` backend) moved from release 1.1 to M7 (owner, 2026-12-16).
  The backend ships as in 0.1.0: GET and HEAD only, no bodies, HTTP/1 only,
  one request at a time. The plan (the backend's description, the
  2026-12-02 decision and the M7 list), `docs/limits.md` and the CHANGELOG
  say so.
- The out-of-band server and the blind checks are an M7 row in plan
  section 3.2, but they were brought forward (bn-gwy8, bn-bze7, bn-a4rr,
  bn-283t and follow-ups) and ship in 0.2.0. They are mapped below.

## Release candidate

| Item | Value |
|---|---|
| Version | 0.2.0 (`Cargo.toml` `workspace.package`, `Cargo.lock` updated) |
| Archive commit | `100b0d16d5877f9ec201a77b00d178239d5901e3` (version bump, CHANGELOG, plan) |
| Archive | `dist/teapot-0.2.0-x86_64-unknown-linux-gnu.tar.gz` |
| Archive size | 36,627,224 bytes |
| Archive SHA-256 | `c96c17159d572acffa3cc183bce910ca454c3f010e699b1055a45df08a261383` |
| Sidecar | `teapot-0.2.0-x86_64-unknown-linux-gnu.tar.gz.sha256`, `sha256sum -c` OK |
| Binary | 95,600,400 bytes, mode 0755, SHA-256 `57305ba5daee94a9d374837844847e385b0413db20c62f7e8d5d6496cc4abc57` |
| Notices | 446,656 bytes, mode 0644, SHA-256 `f6f7badd673a2dd300de2659256846a49f52a734391937ba8cf01714bd6d645c`, byte-identical to the checked-in `THIRD-PARTY-NOTICES` |
| Build | `just release` (scripts/release.sh), release profile, `--features impersonate`, 230.77 s wall, peak RSS 11,122,916 KiB, `CARGO_BUILD_JOBS=12` on a loaded host |

The commits after the archive commit change only `notes/` and
`docs/limits.md`, which are not compiled into the binary. The lead's tagged
build will be of the merged commit, so its archive digest will differ from
the one above.

Archive contents, in order (seven entries, all owned by 0/0):

```
drwxr-xr-x  teapot-0.2.0-x86_64-unknown-linux-gnu/
-rw-r--r--  teapot-0.2.0-x86_64-unknown-linux-gnu/INSTALL               530
-rw-r--r--  teapot-0.2.0-x86_64-unknown-linux-gnu/LICENSE-APACHE      11349
-rw-r--r--  teapot-0.2.0-x86_64-unknown-linux-gnu/LICENSE-MIT          1075
-rw-r--r--  teapot-0.2.0-x86_64-unknown-linux-gnu/README.md            9279
-rw-r--r--  teapot-0.2.0-x86_64-unknown-linux-gnu/THIRD-PARTY-NOTICES 446656
-rwxr-xr-x  teapot-0.2.0-x86_64-unknown-linux-gnu/teapot           95600400
```

Checks on the archive:

- `just package-check dist/teapot-0.2.0-x86_64-unknown-linux-gnu.tar.gz`:
  `377 third-party crates, 17 rider crates (x86_64-unknown-linux-gnu)`,
  exit 0. (0.1.0 had 374. Against the `v0.1.0` notices the new crates
  are `qrcodegen`, `saphyr-parser` and `arraydeque`; `serde` moved from
  1.0.229 to 1.0.230.) The `WARN ... has no license file`
  lines for the 17 rider crates are cargo-about's; the rider text is in
  section 1 of the notices and the check passes.
- Notices: the header says teapot is `MIT OR Apache-2.0` and the
  OpenAI/Anthropic rider covers asupersync and frankentui only. `qrcodegen
  1.8.0`, `saphyr-parser 0.4.1`, `arraydeque 0.5.1` and the bundled word
  list (`teapot-param-names version 1 (2026-12-14), licence MIT OR
  Apache-2.0`) are listed.
- `python3 -B scripts/release-smoke.py dist/teapot-0.2.0-...tar.gz --version
  0.2.0 --target x86_64-unknown-linux-gnu --commit 100b0d16...` (the
  hosted workflow's smoke): `passed version, doctor and loopback capture`.

## Supported platform

Linux x86_64 with glibc (`x86_64-unknown-linux-gnu`) only, Linux 5.11 or
later (`close_range`). Machine: the workstation, Linux 7.3.8, glibc 2.44,
Rust 1.100.0. macOS, Linux arm64, musl and Windows are not claimed
(`docs/limits.md`, `notes/m6-5-layout.md` "Platform").

## Upgrading from 0.1.0

From the layout's compatibility policy, unchanged by this release:

- The first 0.2.0 engine start migrates a project to schema 24 (0.1.0 was
  at 12). It is forward only; 0.1.0 refuses a migrated project. `teapot
  projects backup` before the upgrade is the way back.
- The control protocol is still 2, so a 0.1.0 client and a 0.2.0 engine
  mix; a command new in 0.2.0 fails on a 0.1.0 engine. `--remote` against a
  0.1.0 jump box fails with `remote-pipe-missing` (no `engine pipe`).
- API descriptions are not migrated: import them again.

## Installed tour

The archive was extracted under `/var/tmp/teapot-bn-1844/prefix/` (not
`cargo install`, not `~/.cargo`). Every command below ran that binary
through a wrapper with `env -i` and a fresh `HOME`, `XDG_RUNTIME_DIR` (mode
0700), `XDG_DATA_HOME`, `XDG_STATE_HOME` and `XDG_CONFIG_HOME` under
`/var/tmp/teapot-bn-1844/w/`, `TERM=xterm`, `NO_COLOR=1`. The target was
the workspace's `teapot-testbed` on `127.0.0.1:41955` (plain) and `:45293`
(TLS). A hallpass pass allowed only `127.0.0.1` on those two ports and the
OOB API port, with a ceiling of 5,000 requests. The engine ran with `--pass`
(policy locked) and `--no-enforce`: playpen cannot enforce a loopback
target, so this is an unenforced run. Outputs are trimmed; `...` marks a
cut. Secrets (the setup URL's path, the OOB client secret, JWTs) are left
out.

### Version and build

```
$ teapot version
arch                     x86_64
commit                   100b0d16d5877f9ec201a77b00d178239d5901e3
features                 impersonate=true
param_word_list          count=471, date=2026-12-14, license=MIT OR Apache-2.0, name=teapot-param-names, version=1
profile                  release
protocol                 2
public_suffix_list_date  2026-11-23
target                   x86_64-unknown-linux-gnu
version                  0.2.0
$ teapot version --json
{"version":{"answered_by":"cli","arch":"x86_64","asupersync_version":"0.6.2","commit":"100b0d16d5877f9ec201a77b00d178239d5901e3","engine":null,"features":{"impersonate":true},...,"profile":"release","protocol":2,...,"target":"x86_64-unknown-linux-gnu","version":"0.2.0"},"advice":[]}
$ teapot projects init
schema_version  24
$ teapot proxy start --detach --listen 127.0.0.1:0 --pass tour.pass.toml --no-enforce
engine   build=0.2.0, ..., enforced=false, ..., policy_locked=true, ...
state    running
```

There is no `notices` command: the notices are the `THIRD-PARTY-NOTICES`
file beside the binary (checked above).

### Help, schema and guides

From the installed binary, `--help` exits 0 for every 1.1 command, and
`teapot schema <command>` exits 0 for every registry command among them:
`api import|infer|diff`, `params discover`, `token
decode|edit|sign|crack|attack`, `baselines
save|list|show|export|import|diff`, `proxy setup|qr`, `upstream override
list|clear`, `oob status|mint|poll|show|export`. Help is 50 to 158 lines
each. `oob serve`, `oob client`, `oob unmatched` and `engine pipe` are
front-end commands with no schema (by design, `notes/m6-5-layout.md`). `teapot
guide api|discover|tokens|baselines|remote|phone|oob` each exit 0.
`m6_5_release::the_*_guide_walks_*` run each guide's lines as printed.

### API import, inference, diff and the API crawl

```
$ teapot api import http://127.0.0.1:41955/app/docs-api/spec/openapi.json
document         1
format           openapi-3
operations       6
requests         1
source           url
unplaced         6
Warn: 6 operations are on no origin (the description names none, or only a relative one), so `sitemap show` cannot list them; import again with `--server URL`
$ teapot api import ./postman.json
format           postman
operations       6
source           file
$ teapot api import ./graphql.json --server http://127.0.0.1:41955/app/docs-api/graphql
format           graphql
operations       5
placed           5
$ teapot api import http://127.0.0.1:41955/app/docs-api/spec/openapi.json --server http://127.0.0.1:41955
document         1
placed           6
result           updated
```

Then three requests (`requests send`) to `/v1/health`, `/v1/internal/stats`
(served, not documented) and `/v1/teas?limit=2`:

```
$ teapot api diff 127.0.0.1
both                        2
documented_only             4
observed_only               3
leads                       3
unjoined                    5
...
observed-only    GET   /app/docs-api/v1/internal/stats
both             GET   /app/docs-api/v1/teas
  documented_only  query kind
documented-only  POST  /app/docs-api/v1/teas
  documented_only  body kind; body name
documented-only  DELETE /app/docs-api/v1/teas/{id}
...
$ teapot leads list --rule api.undocumented-endpoint
...  api.undocumented-endpoint  127.0.0.1  /app/docs-api/v1/internal/stats ...
$ teapot api infer 127.0.0.1 --output inferred.json
mode             0600
openapi          3.1.0
operations       5
$ teapot crawl start --from-api 1 --wait
state                 completed
pages                 4
units                 4
api                   allowed=(GET; HEAD; OPTIONS), ..., methods=safe, ...,
                      (method=POST, operation=/app/docs-api/v1/teas, ..., outcome=method-not-allowed);
                      ... (method=DELETE, operation=/app/docs-api/v1/teas/{id}, ..., outcome=method-not-allowed)), planned=4, ...
```

The testbed's counters after the crawl: `docs_api_teas_create=0`,
`docs_api_teas_delete=0`, `docs_api_restock=0`. The safe crawl sent no
state-changing operation.

`api import --graphql http://127.0.0.1:41955/app/docs-api/graphql` exited 1
with `the server answered 400, not a description; nothing was written
(api-fetch-status)`. The standalone testbed's GraphQL endpoint does not
answer the introspection query (it serves the introspection result as
`/spec/graphql.json`), so this is the documented refusal. The live
`--graphql` fetch is covered by
`lab::m6_5_api_url::graphql_introspection_imports_the_schema_of_the_endpoint`.

### Hidden parameter discovery

```
$ teapot params discover 12 --class query,header --dry-run
state     planned
estimate  1401
summary   query: 411 names in 13 batches; header: 60 names in 2 batches
Note: nothing was sent: at most 1401 requests ...
$ teapot params discover 12 --class query --seed 7
job       2
state     completed
units     27
summary   query: found debug
$ teapot leads list --rule params.discovered
id  rank  weight  rule               host       path                point  seen  tested  state
10  6.0   6       params.discovered  127.0.0.1  /app/hidden/report  debug  1     -       open
$ teapot params list --name debug
location  name   nodes  count  example                                       samples_shown
query     debug  0      0      GET http://127.0.0.1:41955/app/hidden/report  -
Note: 1 of these parameters were found by params discover: query "debug": lead 10 (job 2), no flow carried it
```

### JWT workbench

Tokens came from the testbed's verifier rows (`POST /app/jwt/<row>/login`)
and were sent once through teapot so a flow carries them.

```
$ teapot token decode --from 67
alg                HS256
claims.role        user
claims.sub         alice
trust              UNVERIFIED: decoded only; the signature was not checked, so any party could have written these claims
$ teapot token crack --from 67 --wordlist words.txt
found                  true
line                   11
secret_shown           false
words_tried            11
Warn: line 11 of the word list signs this token: its HS256 secret is a word anyone with that list can find, so anyone can sign tokens the server accepts
$ teapot token edit --from 67 --set '/role="admin"'
eyJ...                     (the token alone on stdout)
Warn: UNVERIFIED: edited and not signed. ...
$ teapot token sign --from 67 --set '/role="admin"' --key @weak.key --json
{"token":{"alg":"HS256","bytes":189,"changes":[{"by":"you","op":"set","part":"claims","path":"/role"}],"claims":{...,"role":"admin","sub":"alice"},...
$ teapot token attack 68 --accept-status 200 --plan
summary   7 cases planned, 6 skipped, 0 blocked; 16 requests
$ teapot token attack 68 --accept-status 200 --yes          (row alg-none)
state     completed
units     16
summary   accepted alg:none, alg:None, alg:NONE, alg:nOnE; 3 rejected
$ teapot token attack 69 --accept-status 200 --yes          (row alg-none-control)
summary   none accepted; 7 rejected
$ teapot findings list
1   high      open   token.alg-none  /app/jwt/alg-none/whoami
$ teapot token edit --apply 103 --set '/role="admin"' --yes  (row no-sig, flow 103 was 403)
Note: job 6 ended completed: 1 request sent as flow 104, status 200; ...
$ teapot token sign --apply 106 --set '/role="admin"' --key @strong.key --yes  (row weak-control, flow 106 was 403)
Note: job 7 ended completed: 1 request sent as flow 107, status 200; ...
$ teapot token sign --apply 67 --set '/role="admin"' --key @weak.key --yes
Error: --key is too short, or broken by spaces into words too short, for the masker to keep it out of stored flows and logs: every run of its characters must be at least 16 long (unmaskable-secret)
```

### Baselines and the CI gate

The testbed's `xss-html` issue was fixed first (`POST /app/_fix/xss-html`),
so the baseline holds no finding; `POST /app/_reset` then put it back.

```
$ teapot scan start 108 --checks xss.reflected --wait --yes
findings.reported        0
job                      8
state                    completed
$ teapot baselines save main --job 8
baseline  checks=1, complete=true, ..., findings=0, format_version=1, ..., teapot=0.2.0, ...
$ teapot baselines export main --output baseline.json        (mode 0600, 1011 bytes)
$ teapot baselines import baseline.json --replace
result    replaced
$ teapot scan start 108 --checks xss.reflected --wait --baseline main --fail-on new --yes
baseline.diff.status           comparable
baseline.passed                true
[exit 0]
  (POST /app/_reset: the issue is back)
$ teapot scan start 108 --checks xss.reflected --wait --baseline main --fail-on new --yes
baseline.new_findings          1
baseline.passed                false
baseline.reason                new-findings
Error: new-findings: scan 12: 1 finding(s) the baseline `main` does not hold (baseline.diff.findings, class new)
[exit 3]
$ teapot baselines save ci --job 12
$ teapot baselines diff main ci
status  comparable
            new  gone  unchanged  unevaluated
findings      1     0          0            0
+ finding  f1-83181d14...  xss.reflected medium GET http://127.0.0.1:41955/app/vuln/xss/html p1:query:q: Reflected cross-site scripting in HTML text
$ teapot scan start 108 --checks xss.reflected,sqli.error --wait --baseline main --fail-on new --yes
baseline.reason                new-findings, incomparable
Error: incomparable: scan 14 differs from the baseline `main` in: check-set (baseline.diff.differences)
[exit 3]
$ teapot scan start 108 --checks xss.reflected --wait --baseline nosuch --fail-on new --yes
Error: there is no baseline named `nosuch` (unknown-baseline)
[exit 1]
```

The `incomplete` cause (a cancelled or cut run) was not driven here; it is
`m6_5_ci_exit::a_cancelled_or_cut_run_is_incomplete_and_one_that_also_found_something_says_both`.

### Out-of-band server and binding

The installed binary served the out-of-band server too:

```
$ teapot oob client add tour --data oob-data --json      (secret kept in a 0600 file)
$ teapot oob serve --data oob-data --http 127.0.0.1:0 --api 127.0.0.1:0
interactions: http://127.0.0.1:41997 (loopback)
api: https://127.0.0.1:36915 (loopback)
pin: sha256:0ef4b268...
```

The project was bound as `teapot guide oob` says (`sessions create oob
--secret client=@client.secret`, `config set oob.server|oob.pin|oob.client`)
and the engine restarted:

```
$ teapot oob status
check       state           detail
config      ok              oob.server https://127.0.0.1:36915, oob.pin set, ...
resolve     ok              127.0.0.1 resolved to 127.0.0.1:36915; the pass allows 127.0.0.1:36915
connect     ok              connected to 127.0.0.1:36915
pin         ok              the certificate is sha256:0ef4b268...
credential  ok              the server accepted the client secret
listener    ok              the interaction listener is bound on 127.0.0.1:41997 (loopback); ...
delegation  not-applicable  the server has no DNS listener (no --domain), ...
$ teapot oob mint --purpose ssrf --flow 108 --json
  (curl of the callback URL + "probe?x=1": "ok")
$ teapot oob poll
copied   1
matched  1
id                          label   ...  protocol  source           source_verified  method  target                                 raw_len  new
01MA0VS1783636P1NVWTTJ7BZF  s2lrf…  ...  http      127.0.0.1:42546  true             GET     /s2lrf4cfw5vukqux3m4oi6uihu/probe?x=1  117      true
$ teapot oob show 01MA0VS1783636P1NVWTTJ7BZF
interaction.raw_sha256         d49bf5d43c14504b2a55c7e25e9bbbdcde6804705047286c54f5abe3ca4903c0
label.flow                     108
$ teapot oob export 01MA0VS1783636P1NVWTTJ7BZF --output callback.bin
bytes   117
sha256  d49bf5d43c14504b2a55c7e25e9bbbdcde6804705047286c54f5abe3ca4903c0
```

`sha256sum callback.bin` gave the same digest. A blind scan (`scan start
168 --checks ssrf.oob --points query --oob-window 3 --oob-wait 30`) on
`/app/blind/fetch` completed with 8 requests and no finding: the standalone
testbed binary does not call out (its blind section is configured only
inside a test process). The blind findings are covered by
`oob_blind::a_callback_from_the_target_after_the_send_is_the_blind_checks_finding_and_the_control_has_none`
and the combined world of `m6_5_release.rs`.

### SSH attach

A local `/usr/bin/sshd -D` on `127.0.0.1:42222` (own host key, key-only
login, `ForceCommand` of a script that puts the installed `teapot` on PATH
with the tour's XDG directories), and an `ssh` wrapper on the client's PATH
that adds `-F` with a pinned `known_hosts`, `BatchMode yes` and
`StrictHostKeyChecking yes`. The host alias is `jumpbox`.

```
$ teapot --remote jumpbox --project /var/tmp/teapot-bn-1844/w/work/shop proxy status
engine.listener                  127.0.0.1:46153
...
remote.build                     0.2.0
remote.dest                      jumpbox
remote.instance                  827b94f8e80247ebec14eed54521d585
remote.project                   35e1fc9918c8fd522418ce4f2d54f209
$ teapot --remote jumpbox --project ... flows list --limit 3
176  GET     127.0.0.1  /app/blind/fetch  200 ...
$ teapot --remote jumpbox --project ... findings export --output /var/tmp/.../shop/report.md
Note: redacted: 23 evidence flow(s) are embedded ...
[exit 0]                                     (report.md, mode 0600, on the jump box)
$ teapot --remote jumpbox --project ... proxy start --detach
Error: teapot proxy start cannot run under --remote: the engine runs on jumpbox, and teapot --remote never starts one; start it there (remote-unsupported)
Fix: ssh jumpbox teapot proxy start --detach --project ...
[exit 1]
```

The TUI was opened with `teapot --remote jumpbox --project ...` under
`script(1)` at 120x30 for six seconds, then `q`. Its header read `teapot
jumpbox:shop`, it listed flow `#176 h1 GET .../app/blind/fetch` with its
request head (`User-Agent: teapot/0.2.0`), and it exited 0. Afterwards no
`ssh` master was running and `$XDG_RUNTIME_DIR/teapot/` held no `ssh-*`
directory.

### Phone setup and QR

```
$ teapot proxy setup --address 127.0.0.1 --minutes 10 --yes
address         127.0.0.1:38117
ca_sha256       D5:BF:9F:F5:CB:0A:BB:3D:E6:92:C7:93:DC:19:23:6E:83:C5:99:D7:5D:10:42:F3:D2:29:4E:E8:56:77:58:46
state           serving
url             http://127.0.0.1:38117/<secret path>/
Note: the URL holds a secret path and is shown only here: ...
Warn: the proxy listens on 127.0.0.1:46153 (loopback), so the device cannot use it; ...
$ teapot proxy qr
█████████████████████████████████████████████
████ ▄▄▄▄▄ ██▄▀▄▀█▄▀██▄▀▄▄▀█▄█▄▀▄█ ▄▄▄▄▄ ████
...
$ teapot proxy qr --json
{"qr":{"address":"127.0.0.1:38117",...,"code":{"ecc":"medium","quiet_zone":4,"rows":[...37 rows...],"size":37,"version":5},...}}
```

Both forms were decoded by `rqrr` 0.11.0 (an independent decoder, built
offline from the cargo cache in `/var/tmp/teapot-bn-1844/qrdecode/`): the
`--json` rows and the half-block drawing each decoded to exactly the URL
`proxy setup` printed. `curl --noproxy '*'` of that URL gave `200
text/html` with links to `ca.pem`, `ca.crt` and `ca.der`. The served
`ca.pem` has SHA-256 fingerprint `D5:BF:...:58:46`, as printed, and is
byte-identical to `teapot ca export`. `proxy status` showed
`setup.active true` and the address, not the URL. `proxy setup --stop`
closed it: the URL then refused connections and `proxy qr` exited 2 with
`setup-not-running`.

### Cleanup

The engine (`proxy stop`), the testbed, the out-of-band server and sshd
were stopped. No process mentioning the tour directory was left, and
`$XDG_RUNTIME_DIR/teapot/` was empty. The scratch tree is
`/var/tmp/teapot-bn-1844/` (280 MB).

## Feature map

Each 1.1 row of plan section 3.2, the M7 row brought forward, and the extra
M6.5 bones. Test names are under `crates/teapot/tests/cli/` unless
prefixed `lab::` (`crates/teapot-engine/tests/lab/`). Every test named here
runs in `just check`, except `m6_5_override::live`, which needs the
impersonate feature and runs in `just check-impersonate`.

| Plan row | Installed evidence | Tests |
|---|---|---|
| API import and inference (OpenAPI, Postman, GraphQL in; OpenAPI out; documented against observed) | OpenAPI by URL, Postman file, saved GraphQL with `--server`; `api infer` OpenAPI 3.1; `api diff` and its leads; `crawl start --from-api` safe methods only | `m6_5_api_import::each_format_round_trips_into_the_tables`, `lab::m6_5_api_url::graphql_introspection_imports_the_schema_of_the_endpoint`, `m6_5_api_infer::the_description_reads_back_and_is_the_same_in_every_capture_order`, `m6_5_api_diff::the_diff_joins_documented_and_observed_operations_by_method_origin_and_path`, `m6_5_api_crawl::from_api_checks_its_flags_dry_runs_confirms_with_the_estimate_and_crawls`, `m6_5_release::the_api_guide_walks_from_a_description_to_the_undocumented_endpoint` |
| Hidden parameter discovery | `params discover` found the planted `debug` in 27 requests; lead 10; marked row in `params list` | `m6_5_params_discover::each_planted_input_is_found_and_the_probes_stay_out_of_the_inventory`, `m6_5_params_discovered::a_found_name_is_a_lead_a_marked_row_and_a_line_of_the_jobs_result`, `m6_5_release::the_discover_guide_walks_from_a_flow_to_the_found_parameter` |
| JWT workbench | decode, crack, edit, sign, attack (alg-none found, control clean), edit `--apply` and sign `--apply` (403 to 200) | `m6_5_token::a_supplied_token_decodes_unverified_with_no_project`, `m6_5_token_edit::sign_round_trips_verify_with_independent_fixtures`, `m6_5_token_crack::the_testbeds_weak_secret_is_found_and_its_control_is_not`, `m6_5_token_attack::every_planted_mistake_is_found_and_nothing_secret_is_written_anywhere`, `m6_5_token_apply::one_send_judged_by_the_row_and_no_secret_is_written_anywhere`, `m6_5_release::the_tokens_guide_walks_from_decode_to_a_planned_send` |
| Run baselines and diffing for CI | save, export, import, list, diff; `--fail-on new` exit 0, exit 3 `new-findings`, exit 3 `incomparable`, exit 1 unknown baseline | `m6_5_baselines::the_baselines_guide_runs_as_printed_after_a_scan`, `m6_5_baselines_diff::a_rescan_classifies_each_item_and_only_a_comparable_evaluation_marks_it_gone`, `m6_5_ci_exit::a_clean_comparable_run_exits_0_and_a_new_finding_exits_3_whatever_the_allowance`, `m6_5_ci_exit::a_cancelled_or_cut_run_is_incomplete_and_one_that_also_found_something_says_both`, `m6_5_ci_exit::a_run_of_another_check_set_is_incomparable` |
| Remote attach over SSH | CLI and TUI through a real local sshd; remote identity; `proxy start` refused with the fix | `m6_5_remote::a_real_ssh_session_attaches_the_cli_and_the_tui`, `m6_5_remote::a_tui_attach_logs_in_once_for_all_its_connections`, `m6_5_remote::remote_fails_closed_and_never_runs_here`, `m6_5_engine_pipe::a_pair_of_pipes_carries_status_and_events_at_once_and_ends_on_end_of_input`, `m6_5_release::the_remote_guide_walks_from_the_jump_box_engine_to_a_remote_export` |
| Phone setup by QR code | `proxy setup`, both QR forms decoded by rqrr to the URL, CA served equals `ca export`, `--stop` | `m6_5_proxy_qr::every_form_decodes_to_the_bound_url_which_serves_the_page_and_the_certificate`, `m6_5_proxy_setup::a_non_loopback_address_serves_the_page_in_a_private_network`, `m6_5_release::the_phone_guide_walks_from_the_listener_to_the_exported_certificate` |
| Out-of-band detection (M7 row, shipped in 0.2.0) | `oob serve`, `client add`, `status` all ok, `mint`, callback, `poll`, `show`, `export` byte-exact | `oob::client_add_serve_mint_callback_poll_and_raw_export`, `oob_binding::the_binding_mints_polls_twice_shows_and_exports_byte_exact`, `oob_blind::a_callback_from_the_target_after_the_send_is_the_blind_checks_finding_and_the_control_has_none`, `m6_5_release::the_oob_guide_walks_from_the_configuration_to_an_exported_callback` |
| Second-order scans (bn-3bhm) | not driven | `lab::active_stored::stored_xss_is_found_on_the_page_the_submission_redirects_to`, `lab::active_stored::the_escaped_control_board_gives_no_finding` |
| Stale CSRF refresh (bn-mnt4) | not driven | `m6_5_csrf_refresh::times_refreshes_before_each_copy_and_spends_what_it_sent` |
| Upstream override recovery (bn-2zg9) | `upstream override list` (no override) | `m6_5_override::live::a_challenge_switch_refuses_a_post_on_every_port_until_the_override_is_cleared` (impersonate feature) |
| Body search at `detail=full` (bn-3mos) | `projects init` reports schema 24 | `teapot-store` `index::tests::body_phrases_are_exact_and_follow_deletes_and_reinserts`; performance gate below |
| `impersonate` bodies and HTTP/2 (bn-3v5y) | not in 0.2.0 (moved to M7) | none |

Release-wide suites (all in `just check`, [qualification note](m6-5-qualification.md)):
`m6_5_release::every_1_1_feature_in_one_project_is_contained_and_leaks_no_canary`
(containment and the canary sweep),
`m6_5_release::the_1_1_senders_stop_at_the_pass_ceiling_and_then_send_nothing`,
`m6_5_release::ssh_and_phone_setup_open_no_network_control_port`,
`m6_5_release::every_m6_5_command_is_in_the_help_alone_trial` and
`m6_surface::every_m6_5_command_has_exactly_one_surface_and_published_snapshots`.

## Performance gate (bn-3mos)

The gate is the body-text targets of the 100,000-flow store benchmark: T4
count under 500 ms cold and 50 ms warm, T5 all under 1,000 ms cold and
250 ms warm, for `body:"invalid credentials"` and `body:"add to basket"`,
with capture at 5,000 flows/s or more.

**The quiet-host run did not happen.** `experiments/bn-3mos/qualify.py` was
started from main at 18:57 and waits for ten quiet seconds (load1 at most
12, CPU PSI at most 0.20, the project device under 5 MiB/s and 50 ms busy a
second). Its log, `target/bn-3mos-qualify-main/20261216T185730.preflight.jsonl`
in the trunk (1,800 one-second samples to 19:27), has 54 quiet samples but
never ten in a row, and the script ends after 30 minutes without one (`no
ten-second quiet window`). No run directory was written. Load was low at the
end (load1 near 6); it was the device I/O test that kept failing.

**Judged on the loaded run, per the lead's ruling on bn-1844** (a pass
under load counts; a miss under load means rerun). The run is the one in
[the FTS design note](m6-5-fts-design.md#100000-flow-run-diagnostic-loaded-host),
`qualify.py --no-wait` on 2026-12-16 at load1 53.1 / 50.3 / 47.8 (CPU PSI
4.13) at the start and 28.3 at the end. It exited 0, every answer matched
the generator before and after the 23-to-24 upgrade, and project and backup
verified clean.

| Measure | Loaded run | Target | |
|---|---:|---:|---|
| Unpaused capture | 6,957 flows/s | >= 5,000 | pass |
| `body:"invalid credentials"` T4 count, cold/warm | 396.18 / 16.50 ms | < 500 / < 50 | pass |
| Same T5 all, cold/warm | 754.3 / 35.7 ms | < 1,000 / < 250 | pass |
| `body:"add to basket"` T4 count, cold/warm | 252.78 / 10.64 ms | < 500 / < 50 | pass |
| Same T5 all, cold/warm | 495.9 / 20.0 ms | < 1,000 / < 250 | pass |

**The gate passes on the loaded run.** One measure outside the gate misses:
a bare `login` (no `body:` prefix) T4 count is 599.76 / 49.86 ms against
500 / 50. It goes through the URL and header candidate indexes
(`detail=column`), which bn-3mos did not change; it was a known limit in
0.1.0 too (`m6-exit.md`, storage qualification) and stays a documented
limit, not a gate miss.

## Findings from the tour

Things that did not work as a reader of the help would expect. None blocks
the release in my judgement; the lead decides.

1. **A token once used by `token attack` or an `--apply` is masked in every
   later flow, and the token commands then say `no-token`.** The testbed
   issues the same token for a user on every row (same claims, same secret,
   fixed clock). After `token attack` on alice's token, a fresh flow with
   that token was stored as `Bearer [REDACTED---...]`, and `token edit
   --apply` on it failed with `flow 102 holds no JWT in its headers,
   request target or bodies (no-token)`. The masking is by design (the
   token is a registered secret), but the error should say the flow's token
   is masked as a registered secret, not that there is none. Workaround in
   the tour: another user, or a changed testbed clock.
2. **`token sign --apply` refuses the key `token crack` just found when it is
   under 16 characters** (`unmaskable-secret`). Already recorded as a gap by
   bn-23n5 (`m6-5-qualification.md`). Also, without `--yes` the command first
   prints `confirm it with --yes: teapot token sign --apply 67 --yes`, and
   that suggested command then fails on the key. The key check should come
   before the confirmation.
3. **`token edit` (and `encode`) print the result without a trailing
   newline.** Good for pipes, but at a terminal the `Warn:` line on stderr
   is glued to the end of the token (`...6JUWarn: UNVERIFIED: ...`).
4. **`teapot --project DIR oob serve --help` exits 1** (`unexpected argument
   '--project'`); `oob serve`, `oob client` and `oob unmatched` take no
   project. `engine pipe` does take `--project`. Harmless, but a global
   option that is refused only on these three is a surprise.
5. **An API description imported with the wrong `--server` leaves its
   `api.undocumented-endpoint` leads open after a correct re-import.** I
   first gave `--server http://127.0.0.1:41955/app/docs-api` (the paths
   already hold the prefix); `api diff` raised 5 leads, two of them
   (`/v1/health`, `/v1/teas`) wrong. Re-importing with the origin fixed the
   diff (3 leads) but the two wrong leads stayed open. Operator error first,
   but the stale leads are not closed or marked.
6. `api import --graphql` against the standalone testbed is refused (400):
   a testbed limit, not a product bug (above).

## Checks on the handed-over tree

See the bone's report for the final `just check` and `just
check-impersonate` results on the committed tree.
