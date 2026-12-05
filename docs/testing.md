# Scan and test

Browse or capture the authorized application first. The scan guide covers
passive checks, dry-run estimates, active scans and budgets. Review the
estimated requests and your authorization before active testing.

Findings record evidence. Leads flag candidates for manual investigation.
The fuzz guide covers payload positions and results. The built-in authorization
check `authz.idor` runs in Rust and reserves its ID from Lua registration.
See [Race testing](race.md) for concurrent replay.

```sh
teapot guide scan
teapot guide findings
teapot guide leads
teapot guide fuzz
teapot guide checks
```

## Raw payload mode

By default the point writer keeps a request readable one way. teapot's own
readers check redaction, capture and the crawl's form guard, so the writer
avoids bytes they would read as ambiguous:

- A `;` in a query or form payload is written as `%3B`.
- A file name payload with `"`, `\`, `'`, `;` or a byte that is not
  printable ASCII is skipped (`unwritable-bytes`).
- A query, form or multipart write whose result reads cut or ambiguous is
  skipped.

Some tests need those bytes: file name injection (`a".php`), parameter
pollution through `;`, and multipart parser differentials. Ask for them with
`--raw-payloads` on `fuzz start`, for example
`teapot fuzz start 412 --at multipart:avatar --payloads names.txt
--raw-payloads --dry-run`.

In raw payload mode:

- The payload bytes go in as given at a query, form or multipart point. A
  file name is written between its quotes with nothing escaped.
- CR, LF and NUL in a file name, and the multipart boundary in a value, are
  still skipped. A space or line break in a query is still escaped.
- Scope, the pass, the budget and every send check are the same.
- Each payload flow gets the tag `raw-payload` (`flows list
  tag:raw-payload`). The baseline flows do not. The tag is reserved: `flows
  tag` cannot add or remove it.
- A redacted export (`flows export`, `findings export`) masks the query and
  the body of such a request whole when they read ambiguous.
- `findings show` and `findings export` say "sent in raw payload mode" for
  such an evidence flow (`raw_payload` in JSON).
- The crawl's form guard still refuses such a form.

The mode works with `--at` only. It is refused with `--raw-file` (a template
is already written exactly), `--preset` and `--macro`. Nothing turns it on
but the flag.
