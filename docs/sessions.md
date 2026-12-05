# Sessions, macros and authorization

Capture and check an identity before using it in a comparison. Sessions hold
cookies and credentials in the project database. Macros model sequences and
refer to secrets by name. Compare responses across named sessions and anonymous
access, then review the differences against the application's access policy.

```sh
teapot guide sessions
teapot guide macros
teapot guide authz
```

A login or bearer token seen on in-scope traffic that no session holds is
offered as a session: `flows list` and `flows tail` print the
`teapot sessions capture <name> --from <id>` command, and the TUI shows it on
the offer row (`c` opens it, `X` dismisses it; the project keeps a dismissed
offer as a hash, never its text). A token is shown by a short fingerprint,
never its value. Every piece of an offer or of what the capture proposes that
comes from the traffic (the method, the origin, the user name, the page, the
rule) is shown only when it overlaps no value of the login (a password, a
hidden field, a cookie, a token), either way, as is or percent-decoded up to
three times, whole or split at `/ ? & = ; ,` and spaces. Else it is replaced:
a method that is not `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` or
`OPTIONS`, or fails, is `other`; an origin is `an origin`; the suggested name
is `flow-<id>`, and the capture does not show the user name either; a page is
not chosen. The same gate covers the field name of a value the macro will
probably not replay and of each stored secret (else `a field`), the steps
the capture lists (method as above; a path that fails is not shown), and the
login a `not-a-login` refusal points at (likewise). A value inside the
macro's own method or URL refuses the capture (`capture-leak`). The capture picks a page to check and a
logged-out rule, and says what it chose, so `teapot sessions check <name>`
works with no `--url`. No value the capture saw (a password, a cookie, a
token, a hidden field), nor a cookie or `Authorization` value any request for
a candidate page sent (before or after the login), may appear in a chosen page or rule; if one is
shorter than four bytes, that page is not chosen (a short value the capture
saw withholds every page).

The capture is refused (`capture-leak`) and writes nothing when:

- the target's origin fails the same gate against what the session would
  hold or send (its token, a cookie, the password): the session is bound to
  send its secrets to that origin, so it cannot be shown as a label instead,
  and the refusal names no origin;

- a credential it saw (a password, a hidden field, a token, an
  `Authorization` value) is shorter than four bytes: no check can prove so
  short a value is absent from the macro;
- the macro would send or store a value it saw of four bytes or more, anywhere
  in a step's URL, headers or body, as is or percent-decoded (up to three
  times, `+` as a space too);
- the macro would send a cookie value of one to three bytes as a whole word
  (a run of letters and digits) of any of those, as is or decoded; a short
  cookie value that holds any other byte refuses the capture outright.

Capture the login again against an endpoint that holds no such value.

A cookie value of one to three bytes (`lang=en`, `consent=1`) is not a
secret, so it neither refuses a capture nor withholds the probe page: so
short a value can be guessed. This holds only for a cookie value, and only
when the cookie's name is not sensitive: a name the redactor masks, or one
with `sess`, `sid`, `auth`, `token`, `jwt` or `remember` in it (`sid=ab`
stays strict). Such a cookie is no sign of the session either: a page whose
request sends only such cookies is not taken as logged in, so it is never
the probe page, and a login that sets only such cookies gets no probe page
from them.

When a kept step holds more than 256 parameters (query, body, cookies and
the listed headers together), a query or body longer than teapot reads, or
a multipart part whose headers teapot reads only in part, a secret could
be past what was read, so the capture is refused; the refusal says why and
names no value.

Everything else stays strict at every length: a password, a hidden field,
a token, an `Authorization` value. A password of three bytes still refuses
the capture.

## Redirect fields

A login often sends back where to go after it (`next=/dashboard`). That
value can be a link that grants something by being known (`/redeem/abc123x`,
a reset or invite link), so the capture never stores it in the macro and
never replays it.

These are redirect fields: `next`, `return`, `return_to`, `returnTo`,
`returnUrl`, `return_url`, `redirect`, `redirect_to`. Every field name is
judged the same way, wherever it stands: it is percent-decoded (`+` as a
space) until it no longer changes, at most three times; spaces at either
end are dropped; case is ignored; `.` and a space count as `_`; and it
matches when it is a redirect field cut at its first `[` (`next[]`), or
with each `[` read as `_`. So `NeXt`, `%6Eext`, `redirect.to`,
`redirect+to` and `next[]` are all redirect fields. Other names
(`redirect_uri`, `redirect_url`, `state`, `RelayState`) are judged as any
other value. A name that holds a control character (a NUL, a tab, DEL:
`next%00x`, `next%2500x`, a JSON `"next\u0000x"`) or bytes that are not
UTF-8, as sent or after any round of decoding, refuses the capture ("a
field name with a control character"): a reader that stops at a NUL could
read `next`. This holds for the query, an urlencoded body, a piece after
`;`, a JSON key at any depth and a multipart part name.

What is removed: a redirect field in the query of a request, or in an
`application/x-www-form-urlencoded` body, of the login and of every page
before it. The whole pair goes; every other byte stays. The capture's notes
name each field removed, never its value. If the login needs the field, the
macro may not replay.

What refuses the capture (`login-not-capturable`, naming the field or the
part, never the value), when the step is kept:

- a removed value that is not exactly its bytes percent-decoded (`+` as a
  space) as valid UTF-8, or that a capture reads only in part;
- a removed value that would decode again: it still holds `%` and two hex
  digits, or `+`;
- a removed value of one to three bytes, except `/` (an empty value is
  fine);
- a body teapot cannot read for redirect fields (part `body`): a kept
  step may send only an empty body, an
  `application/x-www-form-urlencoded` body, an `application/json` body
  (UTF-8; not a `+json` type) or a `multipart/form-data` body, by its
  declared `Content-Type`, or, when none is declared, as the shared
  sniffer reads it. Every other body refuses, whatever it holds: XML,
  YAML, CBOR, MessagePack, `text/plain`, `application/octet-stream`, any
  `+json` or vendor type, a bare GraphQL document;
- a redirect field in a JSON body (any key at any depth, after JSON's
  escapes, in any case) or in a multipart body;
- a JSON body teapot cannot read whole: it does not parse (when it says or
  looks like JSON), has bytes after its value, nests more than 128 deep or
  holds more than 100000 values, or an object in it holds a key twice;
- a multipart body teapot cannot read for certain: a boundary it does not
  read, a boundary named twice, no delimiter at all in a body that is not
  empty, a delimiter that does not start a line or is not followed by a line
  end or `--`, a part that holds another message (`multipart/` or
  `message/` in its headers), part headers that hold an RFC 2047 encoded
  word (`=?`), a part whose headers are anything but one plain
  `Content-Disposition: form-data` (a `name`, maybe a `filename`, nothing
  else) and at most one `Content-Type` (`text/plain` with a UTF-8 or
  US-ASCII charset for a field; for a file, only
  `application/octet-stream`, `text/plain`, `application/pdf` or an
  `image/`, `audio/` or `video/` type with no structured suffix, so a
  CBOR, YAML, JSON, `+json` or `+cbor` file refuses), so a
  `Content-Transfer-Encoding`, a `Content-ID`, any other header, a part
  header block longer than 8 KiB, a part header block with any byte that
  is not printable ASCII (a byte past 0x7E, a tab, a lone CR or LF; the
  part's name is read through lossy UTF-8, so such a byte could hide a
  redirect name), a part `charset` named twice, a folded
  line or a structured part refuses, a part charset other than UTF-8, US-ASCII or
  ISO-8859-1, a part with no blank line after its
  headers, a `*` anywhere in the `Content-Type` or in part headers (RFC
  2231 extended or continued parameters, such as `name*0=ne; name*1=xt`),
  part headers that hold a redirect field name anywhere, a backslash or a
  percent escape, or a `Content-Disposition` with two parameters whose name
  starts with `name`;
- a body sent with two `Content-Type` headers, a `Content-Type` longer
  than 1 KiB or naming `charset` twice, or content-encoded in a way
  teapot did not decode;
- a body that is not multipart and holds a NUL byte or starts with a UTF-16
  or UTF-32 byte order mark (a JSON or form reader may decode it, and
  teapot reads bytes), or a `Content-Type` that declares a charset other
  than UTF-8, US-ASCII or ISO-8859-1 (for a form or JSON body, other than
  UTF-8 or US-ASCII), or a `charset` parameter it cannot read, or a
  `Content-Type` or `Content-Encoding` that holds an RFC 2047 encoded word
  (`=?`). A login
  capture refuses these unusual bodies on every kept step, whether or not
  a redirect field is in them;
- a query or urlencoded body with a field name of 256 bytes or more, raw
  or decoded (teapot's parser cuts names there), or a name still
  percent-encoded after three rounds;
- a redirect field after a `;` in a query or urlencoded body (some servers
  split pairs there);
- a body that looks like JSON after a byte order mark (teapot cannot parse
  it);
- a step whose parameters teapot read only in part (above);
- kept steps that together send more than 64 distinct removed values of
  four bytes or more, or more than 64 KiB of them (part `redirect fields`);
- a removed value of four bytes or more that the session would keep or
  send outside the macro, as it is or in any form the macro check reads: a
  stored secret (a password, a `--hide-field` value, a sensitive field
  nothing explains), a learned `Set-Cookie` line, or the bearer
  `Authorization` header (part `redirect fields`, naming the secret, cookie
  or header; no secret reference makes it exempt), or such a value still
  percent-encoded past the forms read. With `--replace` the session is
  checked as it would be stored, all of it, not field by field, and as
  the exact bytes that are stored, never a re-encoding: each column of the
  `sessions` row as bound to the database (every key and value of its jar,
  extra headers, CSRF tokens with their names, sources and pages, origins
  and state), the name and value of every secret row it keeps, the whole
  `config.toml` as the save will write it (not only the session's table:
  a removed value anywhere in the file refuses), and the macro file's
  bytes, old and new alike. JSON columns are also read key by key and
  string by string through JSON's escapes, and `config.toml` and the macro
  through TOML's. The refusal names where the copy is (a cookie, header,
  CSRF token, origin, the session row, a secret, a secret name, the
  declaration in `config.toml`, the macro). Nothing is written. The proof is made where the session is
  written, on the state read there, under one lock: the project's
  `config.toml` lock, which every command that changes `config.toml`
  (`sessions set`, `config set`, `scope`, `rules`, `hosts`, `intercept`,
  `pass`, offline or in the engine) holds from its read to its write. The
  capture takes it before it reads `config.toml` again and holds it to the
  end: first the declaration, checked before it is written; then the
  database, every secret row the session keeps read again and checked
  before any write; then the macro. Another command that changes
  `config.toml` in the meantime waits. A failure after the declaration
  was written puts `config.toml` back as it was (one read, then an atomic
  replace, under the lock), but only when the file still holds what the
  capture wrote; otherwise the file is left as it is and the capture
  refuses (`config-changed`). After the session and macro are written,
  still under the lock, `config.toml` is read once more: if it is not what
  the capture saved, the capture reports `config-changed` ("config.toml
  changed during the capture"; the session and macro are written, check
  the session). This proof defends against values that arrive in recorded
  traffic. A process that writes `config.toml` without teapot's lock is a
  local actor with write access to your configuration, which can put any
  value there at any time; such a writer is out of scope, and teapot only
  refuses to overwrite its change or to report success over it;
- a capture too large to check: every check (the removal of the redirect
  fields from the login and every page before it, eight units for each
  byte of a request's target and body; the macro's literal forms, each
  JSON key and string, what the session keeps, the final leak check) is
  charged to one budget of 256 MiB of prepared and scanned bytes before it
  runs, and a check past it refuses the capture (part `macro`, `work
  budget`). The removal is linear in the request: its pairs are read one
  at a time, a request with more parameters than a capture reads is not
  read past the cap, and the removed pairs are cut in one pass. The
  removed values are searched for together, in one pass of each text.

Then teapot proves no copy is left. Each distinct removed value of four
bytes or more of a kept step (a value of a flow that is not a step is never
written, and is not searched for) is a value the capture saw: a copy of it anywhere the macro would send
or store (a `Referer`, an `Origin`, another header, another field, a path),
as is or percent-decoded up to three times, refuses the capture
(`capture-leak`), and no probe page or rule may hold it. Each key and string
of a kept JSON body is read through JSON's escapes (`\/`, `/`) and
then the same way. Each text is prepared once and searched for every
removed value, in those forms and in what is left at the end of the three
rounds: `+` as a space, and one more percent round. A copy there refuses the
capture, and so does a text that one more percent round still changes. A
`+` alone refuses nothing (base64 is full of them). Copies in other encodings (base64, HTML
entities, JSON escapes outside a JSON body) are not looked for, as for every
other value.

See [Crawl](crawl.md) for authenticated discovery.
