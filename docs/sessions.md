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

A kept request whose JSON body names one key twice in one object
(`{"password":"a","password":"b"}`, at any depth) is refused too, and so
is `macros record` of one (`duplicate-json-key`). Servers differ on which
value they read, and teapot reads only the last, so the other value could
not be checked before it was written to the file.

A value that no response explains (a token made by a script, a value the
user typed) is judged on every step the capture keeps, not only on the
request that sent it first. When a flow the capture leaves out sent it
first and a kept step sends it again, the kept step's copy is a replay
gap of that step, like any other. Under a sensitive name it is stored as
a secret; otherwise the macro would hold it, so the capture is refused.

Each stored secret holds one value. When one field name carries two
different values (twice in one step, or in two steps), the second value
gets its own secret (`api_key_2`), so a replay sends each value where it
was sent. The same value sent again uses the same secret. If a reference
would stand for a value other than the one it replaces, the capture is
refused.

Each secret in a form, query or JSON field is also written again by a
`substitute`, so a replay sends it encoded: `&`, `%`, `+`, `=` and a space
in a password go out percent-encoded. A `form:password` substitute sets the
first `password` field and drops the others, so when a name is sent more
than once in one request, each field gets its own: `form#1:password`,
`form#2:password` (the same for `query#2:`). A cookie or header name sent
more than once in one request gets no substitute.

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

## Who the session is: the identity probe

The page `sessions check` asks is the session's `probe` in `config.toml`.
When that page names the logged-in user, `principal` says how to read the
name from its answer, as a macro step's extract rule without its variable:

```toml
[sessions.alice]
probe = "https://app.example.test/api/me"
principal = { from = "json_pointer", expr = "/user" }
```

A blind scan reads the name right before and right after each send that
carries a label, and marks a finding doubtful when a send of its label
read two names or a probe failed (docs/oob.md, "Session drift"). The name
is read exactly (nothing trimmed; for JSON, its type too) and kept only as
a salted SHA-256 digest, never shown. `principal` needs `probe` (`sessions capture`
proposes one). `config set` refuses every key of a session, so write
`principal` in `config.toml` and restart the engine.

`sessions create NAME` over a name that already has a `[sessions.NAME]`
table (written by hand, with no stored session yet) sets only the keys you
gave it: `login`, `logged-out` and `headers`. Every other key (`probe`,
`principal`, `identity`, a rule you did not pass), the comments and the order
stay, and so do the other tables. A key you did give replaces the old value.
The exception is `headers`: the table's list names the headers `anon`
strips, so a create whose `--header` names lack a name the table lists is
refused, naming `headers` and the missing names. Name them too, or take them
out of `config.toml` first. `sessions check --save` writes its one key the
same way. `sessions capture` of a name with a table and no stored session
starts from that table (a probe or rule you set stays) and is refused for the
same dropped header names. `sessions set`, `use` and `remove` read the
whole section and write it back, so they keep every key but not the comments.

## Credentials in a macro URL

A macro file that holds a literal credential is refused when it is loaded
or recorded. In a URL, header, body or substitution, a credential is user
information that a URL parser reads: a password in an authority
(`https://alice:pw@shop.test`, an IPv6 host or a port too), or a user name
alone in the authority of the step's own URL. Two or more `/` or `\` start an
authority with or without a scheme before them, because a browser or server
reads a scheme-relative `//alice:pw@host` against its page. The text is read as written
and decoded once, because a server decodes a path or a query once
(`/r/https:%2F%2Falice%3Apw%40host` is refused). An address elsewhere is no
credential: `https://shop.test:8443/cart?email=a@b.c`, `localhost:3000/@user`,
`/users/alice%40example.test` and `mailto:a@b.c` load. Masking in logs and
exports is wider on purpose: it hides anything after a colon up to a later
`@` in the same word, so those examples still show masked there.

## Reference values that change a request's shape

A macro reference (`{{secret:s.password}}`, `{{session.cookie.sid}}`,
`{{session.header.x}}` or a variable) is sent as its value, with no
escaping. A value that holds bytes of the body's own grammar could move a
secret out of the field that redaction masks. For example, `x" data-note="y`
closes an HTML attribute, and `</textarea>` closes a sensitive element. So
before a step is sent, every resolved value in its body is checked against
the body's type. A value that fails the check refuses the step: nothing is
sent, and the error names the reference, never the value or the byte. The
type comes from the step's `Content-Type` and the same gate the redactor
uses.

| Body type | A reference value may not hold |
|---|---|
| HTML, XML or `+xml` | `<`, `>`, `&`, `"`, `'`, a control byte, or text that is not UTF-8 |
| `application/x-www-form-urlencoded` | `&`, `=`, `;`, `#`, a control byte, or a `%` that does not start a `%XX` escape |
| `multipart/form-data` | a control byte (CR and LF are control bytes), or `--` followed by the boundary |
| JSON, or no `Content-Type` | `"`, `\`, or a control byte |
| anything else | no check (the redactor masks the whole body) |

A form value may hold `%XX` escapes and `+`, because those are the form's
own encoding: a value recorded from a form body is stored that way. They
decode inside the value and cannot end its field.

In headers, a reference value may not hold a control byte other than TAB,
so it cannot add a line. In a `Cookie` header it also may not hold `;` or
`,`, so it cannot add a cookie. In the URL it may not hold a space or a
control byte, and every reference in the URL is atomic: its value also
may not hold `/`, `?`, `#`, `&`, `;`, `=`, `+`, `:`, `@`, or a `%` that does
not start a `%XX` escape. So no value can add a path segment, a query field
or a fragment, or make a place for a later reference. If a `query:`
substitute of the step rewrites a reference, the reference is written
percent-encoded instead. A macro file's URL always starts with a literal
scheme and host, so a reference is never the base or the whole URL there.
(The renderer exempts only a variable that is the entire URL, which keeps
just the space and control-byte rule; a secret or session reference is
atomic even then.)

Each value is checked alone, so the step is also checked whole. It is
rendered twice more, with every reference replaced by one of two inert
placeholders that differ but keep the value's JSON kind: `x` and `y` for
a string or anything else, `0` and `1` for a JSON number, `true` and
`false` for a boolean, `null` and `0` for `null`. The resolved value is
never copied. All three renderings must have the same structure, or the
step is refused, and the error names every reference in that part:

- URL: the scheme and host, the number of path segments, the query field
  names (a field with no `=` marked as one) and whether there is a fragment
  (a variable that is the entire URL is not compared);
- body: what the redactor's own readers read in it, with each redaction
  decision. The body is not parsed a second time: the same readers that
  redact exports run over each rendering with a recording on, and note
  what they read, decoded as they decode it. A recording keeps only a
  running SHA-256 of its notes and their count, so it takes constant
  memory; each note is charged to the redactor's work limit, and a body
  past that limit counts as unreadable. The renderings are read in order,
  the two inert ones first, and the check stops at the first difference:
  - form body: each field name, percent-decoded, and whether its value is
    masked; a field with no `=` (a flag) by its decoded name, marked;
  - multipart body: the number of parts and each `Content-Disposition`
    field, decoded, and whether the part is masked;
  - JSON body: every container, every key as the key reader decodes it
    (so `\u0077` is `w`), and the kind of every value, with whether it is
    masked;
  - HTML or XML body: every tag, attribute name, comment and declaration,
    and for each element the decisions the reader makes on the decoded
    attribute values: a sensitive control (from `type`, `autocomplete`,
    the name and the rest), a sensitive `meta`, a sensitive element, and
    whether each attribute's value is masked. So a reference in `type` or
    `autocomplete`, even beside a character reference such as
    `&#116;{{kind}}`, that makes a control safe at send time refuses the
    step.

The check fails closed. If either rendering of a part that holds a
reference cannot be read whole by the redactor's readers, the step is
refused: a multipart body cut at the 10,000-part limit, or one that does
not frame whole; JSON that does not parse (it is read with no depth
limit); markup the strict HTML or XML reader does not accept. Only a body
with no `Content-Type` that is not JSON in either rendering is let
through, because the redactor masks it whole. A body without references
is not compared.

So a delimiter made from a value and the text around it (`\r\n-` then a
value `-B`, which together open a multipart part), or from two adjacent
values, refuses the step. A reference that supplies a name (a query or
form field, a flag, a JSON key, a tag or attribute name) refuses the step
too, whatever its value, because its two placeholders give two names. A
JSON number or boolean as a whole bare value keeps its kind and renders
(`{"n": {{num}}}`). A bare `null` value does not, because its
placeholders are two kinds: quote it, or write `null` in the macro.

A `substitute` puts its value through the typed edit for its
location: a form or query value is percent-encoded, a JSON value is written
as a JSON string or number, and a cookie value with `;` is refused. So a
substituted value cannot change the body's shape.

To send a value that the check refuses, put it in a `substitute` at a
`form:`, `query:` or `json:` location, which encodes it. Or encode the
value before it is stored. When the name is sent more than once, write
`form#2:<name>` (or `query#2:`) for the second: it sets that field and
keeps the others, where `form:<name>` sets the first and drops the rest.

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

A login that had not ended, or whose request body is not stored, is refused
(`login-not-capturable`): capture it when it has ended, or log in again.

What else refuses the capture (`login-not-capturable`, naming the field or the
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
