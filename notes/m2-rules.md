# Rules stage: choices for the owner (bn-g4f)

Written for bn-g4f on 2026-11-20. The decision of 2026-11-19 names `map-remote` as the rule that changes a request's destination and leaves two cases open. This note records what the code does, so the owner can confirm or change it.

## A header rule that changes `Host`

A `set-header` or `replace` rule that changes the `Host` header of a request moves the request's destination with it (`rules::stage::follow_host`, `rules::map_remote::host_destination`): the new `Host` value names the host and port, the scheme stays. It is then a destination change in every sense: originated, scope and pass checked on the new host, one allocator unit (the stricter reading the bone asks for).

Tested in `lab-tests/rules.rs`, `content_only_draws_nothing_and_a_host_change_draws_one`.

If the owner prefers the other reading (a `Host` change is content only and the request still goes to the old destination), delete the `follow_host` call: the gate then refuses such a request with a pass attached (`destination-disagrees`), because it would carry a name that is not its destination's.

## A filtered rule that matches out-of-scope traffic

As decided: the stage checks the edited request as originated traffic and answers with a local `403` naming the rule, the host and `teapot scope add <host>` (tag `rule-refused`). The check is on what would be sent, so a `map-remote` from an out-of-scope host to an in-scope one is allowed (the out-of-scope host is never contacted). Not yet tried against real browsing; record here if it gets in the way.

## Known limits

- Inside an intercepted `CONNECT` tunnel, `map-remote` (or a `Host` change) is refused: the gate's name checks read the tunnel's `CONNECT` authority and the client's TLS server name as names of the request (`names::extract_names`), and those still name the old host. Relaxing that for edited requests is a gate change (bn-1xl / bn-3e1), not made here.
- `replace` on a body with a `Content-Encoding` other than `identity` is skipped (tag `rule-skipped:<name>`): the rule would edit compressed bytes.
- An edited relayed request is admitted as originated work (`WorkKind::Rule`) and its ticket is checked before every upstream write; waits on the peer are not yet cut by a stop (`Ticket::cut`), so a stop takes effect at the next write or when the exchange ends.
