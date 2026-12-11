# Third-party validation: what it found and what changed

The full record is [docs/validation/third-party-2026-12.md](../docs/validation/third-party-2026-12.md).
This note is the short version that bn-1o03 asks for.

## The runs

`scripts/third-party-validation.sh` starts OWASP Juice Shop 20.5.0, DVWA
(security level low) and VAmPI in podman, bound to 127.0.0.1. It runs
teapot against them as a tester would: crawl, log in, capture sessions,
scan (GET only, then every method), `authz compare` and export findings.

- **2026-12-01/02** (bn-2n5z, main of that date): the first run. DVWA 8 of 9
  expected issue classes found, Juice Shop 4 of 11, VAmPI 2 of 3.
- **2026-12-04** (main 4045b549): the same results after the fixes listed
  below. Juice Shop still found no SQL injection.
- **2026-12-08** (main 8457e476, release build with `impersonate`, real
  Chromium 1217; Juice Shop and DVWA only): the re-run after bn-a86r.

## What it found

- **14 check gaps (G1 to G14)**: SQL injection limited to one payload shape
  per check (G1 to G4), redirect allowlist bypass (G5), traversal depth
  (G6), Node stack frames in HTML (G7), `serve-index` listings (G8),
  `javascript:` proofs in `<script src>` (G9), nested JWT claims (G10),
  second-order reflection (G11), GET forms that change state (G12, G13),
  and passive checks that skip scan answers (G14).
- **8 teapot bugs**: a false `capture-leak` on common passwords, a
  relative `Location` the logged-out proposer ignored, a `status:401` rule
  that paused a session on an ordinary 401, a scan that did not notice the
  target died, a crawl that ignored `<base href>`, a second scan that
  planned 0 endpoints, `doctor` reporting no browser when one was
  configured but not approved, and `authz compare` calling two pages
  `same` when only the user's own identity differed.
- **False positives**: DVWA 2 kinds (3 findings), Juice Shop 2 kinds (10
  findings) and 1 compare cell, VAmPI none.

## What changed because of it

| Found | Fixed by |
| --- | --- |
| G1 to G4 (SQL injection shapes) | bn-a86r; the URL and path part of G4: bn-10kc; on `--macro` scans bn-1899 |
| G5 to G8 (redirect, traversal, Node frames, listings) | bn-35jk |
| G9, G10, G12, G14 (stack traces in scan answers) and the passive false positives | bn-g3fx |
| G13 and bug 5 (crawler and `<base href>`) | bn-2ixs |
| Bugs 1 to 3 (session capture) | bn-39fr |
| Bug 4 (target died) | bn-3m6r |
| Bug 6 (second scan) | bn-3a33 |
| Bug 7 (`doctor`) | bn-3rgp |
| Bug 8 (`authz compare` identity) | bn-28z2 |

G11 (second-order reflection) is not fixed, and G14 is fixed for stack
traces only; [docs/limits.md](../docs/limits.md) says so.

## The 2026-12-08 re-run

- **DVWA**: unchanged, with three more true findings. `sqli.time` now finds
  `sqli`, `sqli_blind` and `brute` (`username`): G3's quoted-string delay.
  All of them are real injection points at level low. The other findings
  are the same as on 2026-12-04, with no new false positives. Requests:
  3,254 (GET scan) and 3,842 (every method).
- **Juice Shop**: `sqli.error` now finds the product search
  (`GET /rest/products/search`, `q`) from the SQLite error (G1). Before
  bn-a86r it found no SQL injection. Requests: 6,401 and 7,237.
- **Juice Shop login: planned, but the SQL error had no signature.**
  `POST /rest/user/login` was in the plan: the plan holds 61 endpoints and
  `scan.endpoints` lists the first 50, which hid it. The scan sent the
  email payloads (G4); the `'` value answered 500 and the balanced `''`
  answered 401, but the 500 page of this Juice Shop build carries only
  Sequelize SQLite stack frames, not an `SQLITE_ERROR` text, so no
  signature matched. A frame names the driver, not a syntax error (a
  rejected bound write or SQLITE_BUSY shows it too), so it is not a firm
  signature (review cr-2f9jas). The separate check `sqli.driver-error` reports it as a tentative
  lead, "Possible SQL injection (SQLite driver error, class unknown)",
  with no verify rule: a tester confirms it by hand. A re-run that found
  the login as a firm finding used the frame as a signature and no longer
  applies; the tentative lead has not been re-run.
  The same run reported 2,319 `disclosure.stack-trace` findings, one per
  payload-mangled path. Fixed by bn-35as: a finding on a scan answer is
  now keyed by the endpoint of the scan's base flow, and each mangled
  answer is an evidence row of it.

The output of the re-run is in `target/tpv-8457b` of the workspace that ran
it; it is not committed.
