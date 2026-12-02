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

See [enforcement limits](limits.md#engagement-enforcement-and-accounting).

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
