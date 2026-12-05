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

See [Crawl](crawl.md) for authenticated discovery.
