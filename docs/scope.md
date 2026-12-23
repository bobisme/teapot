# Scope, hallpass and playpen

Scope controls destinations for sends and edits. A hallpass pass records
approved addresses, time windows and request ceilings. On Linux, playpen can
constrain the engine's network access and keep pass accounting on the host.
Keep the pass in a separate directory that contains neither the project nor
the working directory. Review the reported enforcement state.

```sh
teapot guide limits
teapot guide refused
```

In the TUI, a send refused for scope asks "Add <host> to scope and send?".
This holds for every action that sends: replay (`r`), the `:` line, the scan
dialog, authz compare, macro runs, findings verify, the request editor and
the intercept editor. Enter adds that exact host (never a wider pattern) and
sends once more, but only when the refusal proves the call sent no request:
the engine counts every request the call wrote (source fetches, logins,
steps) and says `requests-sent: 0`. A refusal without that count, or with a
larger one (a macro stopped at step 2), only adds the host: run it again by
hand. The main request's scope check comes before any helper request. `authz compare` checks every request it would send before it starts a job: a refusal ends the command with `requests-sent: 0` and no job exists. Escape adds nothing. A refusal for a pass, a stop or a time
window does not open the dialog. When scope is empty and a suggestion
exists, the flow table shows only the suggested hosts (the filter bar says
"suggestion"); `F` shows every flow again.

See [enforcement limits](limits.md#engagement-enforcement-and-accounting).

## Changing the scope while requests wait

`teapot scope remove` and `teapot scope clear` apply at once, also to requests
that teapot has already accepted. The rule is the same for the native and the
impersonate backend. When the command has returned:

- **A request that has not started and is no longer in scope is not sent.** It
  may be waiting for its host's turn, for a request unit, for a connection or
  for a free HTTP/2 stream. It gets the usual `out-of-scope` refusal: exit 4
  from a command, `403` through the proxy. A job counts it with its other
  refusals, lists it, and goes on. Its request unit goes back, except the one a
  `requests send --ref` reserved, which stays used.
- **A request that has started finishes,** its response included. It has started
  once the connection has taken its first byte, or, on the impersonate backend,
  once its turn has come and teapot has begun to send it. A race has started when
  its first bytes are out, although each member still holds back its last byte.
- **A request that is still in scope keeps its place.**

A connection that is being made when the scope changes may still be completed,
but the withdrawn request is not sent on it. Adding the host again does not bring
a withdrawn request back: send it again.

This covers what the scope covers: teapot's own requests, and proxied requests
that a rule, a script or an intercept edit changed. Your client's unchanged
traffic is not bound by scope, and a scope change does not cut it.

A message that you inject into a WebSocket toward the server follows the same
rule. It may be waiting for its host's turn, for a message that is still open,
for an earlier injection or for a slow server. If its host has left the scope
before its first byte is written, it is refused as `out-of-scope` and the
WebSocket stays open. Its request unit goes back, except one that a job started
with `--ref` reserved, and a job counts the refusal with its others.

## Pinned clients and pass-through

A client that pins the server's certificate rejects teapot's certificate.
After three rejections in a row, and only when another client in the run
trusts the teapot CA, teapot acts as follows:

- By default, teapot keeps intercepting the host. The failed flow,
  `proxy status` and the TUI give the `teapot config set ignore-hosts`
  command that passes the host through, and say that
  `proxy.auto-passthrough` is off.
- With `teapot config set proxy.auto-passthrough true` (read at the next
  engine start), teapot passes an out-of-scope host through without
  interception until the engine stops. Its traffic is not captured, checked
  or intercepted. `proxy status`, `flows list` and the TUI say so, name the
  setting, and give the `ignore-hosts` command that keeps it so. The switch
  holds only for the host's own TLS server name. teapot reads each
  connection's TLS hello first. A connection that names another server,
  such as an in-scope host on the same address, is intercepted, not passed
  through. A connection whose first bytes are not a TLS hello is closed.
- An in-scope host is never passed through automatically. A host on a pass
  destination that lists names is never passed through automatically
  either. teapot keeps intercepting the host. The failed flow, `proxy
  status` and the TUI show the `ignore-hosts` command that passes it
  through by hand.
- When `scope add` covers a host that was passed through, teapot intercepts
  it again from its next connection. The command's advice says so and gives
  the `ignore-hosts` command.

Turn on `proxy.auto-passthrough` only when you would accept an
`ignore-hosts` entry for each such host. teapot cannot see the HTTP `Host`
(or HTTP/2 `:authority`) inside a tunnel it does not decrypt. A client can
connect to a passed-through host, name that host in its TLS hello, and then
ask a shared server for an in-scope name. teapot does not capture, check or
intercept that traffic.
