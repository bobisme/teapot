> M6 update (bn-y8cw): the Host-only behavior described here for rules still applies to rule and Lua edits. Intercept and replay instead keep the connection destination when only Host changes; see plan section 9.5.

# Rules stage: choices for the owner (bn-g4f)

Written for bn-g4f on 2026-11-20. The decision of 2026-11-19 names `map-remote` as the rule that changes a request's destination and leaves two cases open. This note records what the code does, so the owner can confirm or change it.

## A header rule that changes `Host`

A `set-header` or `replace` rule that changes the `Host` header of a request moves the request's destination with it (`rules::stage::follow_host`, `rules::map_remote::host_destination`): the new `Host` value names the host and port, the scheme stays. It is then a destination change in every sense: originated, scope and pass checked on the new host, one allocator unit (the stricter reading the bone asks for).

Tested in `lab-tests/rules.rs`, `content_only_draws_nothing_and_a_host_change_draws_one`.

If the owner prefers the other reading (a `Host` change is content only and the request still goes to the old destination), delete the `follow_host` call: the gate then refuses such a request with a pass attached (`destination-disagrees`), because it would carry a name that is not its destination's.

## A filtered rule that matches out-of-scope traffic

As decided: the stage checks the edited request as originated traffic and answers with a local `403` naming the rule, the host and `teapot scope add <host>` (tag `rule-refused`). The check is on what would be sent, so a `map-remote` from an out-of-scope host to an in-scope one is allowed (the out-of-scope host is never contacted). Not yet tried against real browsing; record here if it gets in the way.

## A moved request inside an intercepted tunnel (bn-etr1)

Lead decision, 2026-11-20: the `CONNECT` authority and the client's TLS server name are facts of the client-side connection. They name what the client asked for, not what teapot sends.

The rule, as the code applies it (`gate::pipeline::judged_facts`):

- A request whose destination a stage moved (the pipeline recorded `EditScope::Destination`: the destination differs from the one the request arrived with; `map-remote`, a `Host`-changing header rule, an intercept edit of the host) is judged as it will be sent. The gate (`Gate::permit_for`: name conflicts, the pass, scope) and the rules stage's scope check read its request line, its `Host` headers and the new destination, and leave the tunnel's `CONNECT` authority and client server name out. The connector sends the new destination's name as the upstream TLS server name and verifies the certificate against it (`upstream::connector`, `Target::server_name`); that name is the destination, which scope and the pass check.
- Every other request (unedited, or edited in content only) is judged as before: the tunnel's names are names of the request, and a `Host` that disagrees with them is refused (`host-disagrees`).

Why it gives an unedited request nothing: the client-side names are dropped only on `EditScope::Destination`, which the pipeline records only from a stage's change of the destination (`body_phase::request_edit`), never from anything the client sends. The client facts recorded on the flow are unchanged. Dropped names never reach the wire: teapot ends the client's tunnel and TLS and opens its own connection, named for the new destination.

Tested in `lab-tests/rules.rs`, the four `..._inside_a_tunnel_...` cases.

## Known limits

- `replace` on a body with a `Content-Encoding` other than `identity` is skipped (tag `rule-skipped:<name>`): the rule would edit compressed bytes.
- An edited relayed request is admitted as originated work (`WorkKind::Rule`) and its ticket is checked before every upstream write; waits on the peer are not yet cut by a stop (`Ticket::cut`), so a stop takes effect at the next write or when the exchange ends.
