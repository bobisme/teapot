# Phone setup

A phone or another device must trust teapot's root certificate before
teapot can read its HTTPS traffic. There are two ways to get the
certificate onto it.

- **Through the proxy.** Point the device's HTTP proxy at teapot, then open
  `http://teapot.invalid/`. teapot answers that name itself.
- **Directly.** `teapot proxy setup` serves the same page on an address of
  this machine, for a device that does not use the proxy yet.

## `teapot proxy setup`

Start the proxy on an address the device can reach, then open the setup
listener on that address: `teapot proxy start --detach --listen
192.168.1.20:8080`, then `teapot proxy setup --address 192.168.1.20`.

`--address` is required. It is one address of this machine that the device
can reach, with an optional port: `192.168.1.20`, `192.168.1.20:8090`,
`fd00::20` or `[fd00::20]:8090`. With no port, teapot takes a free one.
An IPv4-mapped IPv6 address such as `::ffff:192.168.1.20` is read as its
IPv4 address. `0.0.0.0`, `::`, a multicast address and `255.255.255.255`
are refused in every spelling, mapped forms such as `::ffff:0.0.0.0`
included, because they are not one address. An IPv6 setup socket never
accepts IPv4 connections.

teapot tells you what it will open and asks you to confirm. Without a
terminal (a script or an agent), the command needs `--yes`. Without it, the
command is refused and binds nothing. Scripts (`t.cmd`) cannot call it.

The command prints a URL such as `http://192.168.1.20:41234/<secret>/`.
Open it on the device. The path holds 256 random bits. The URL is shown
only in this reply. It is not in `teapot proxy status`, the log or the audit
log. teapot masks the secret (`[REDACTED---]`, same length) in everything it
stores or logs, from before the listener is bound until the engine stops.

What the setup listener does:

- It serves the setup page and the root certificate (`ca.pem`, `ca.der`,
  `ca.crt`). It never serves the key.
- Every other request gets a `404` with no body. This includes a guessed
  path, an expired path, another method and a proxy request.
- It reads one request per connection: a head of at most 8 KiB, and no
  body. A longer head is closed with no reply.
- It relays nothing. It is not the control socket. The proxy listener keeps
  its address.
- It closes after `--minutes` (15 by default, 60 at most), at
  `teapot proxy setup --stop`, or when the engine stops. One runs at a time.

`teapot proxy status` shows `setup.active`, `setup.address` and
`setup.expires_at`.

The setup listener does not change the proxy listener. If the proxy listens
on loopback, the device can get the certificate but cannot use the proxy.
Then stop the engine and start it with `--listen` on a reachable address.
The reply warns you about this (`proxy-on-loopback`).

A request for the setup URL that goes through the proxy is refused as a
loop (`loop-detected`). Like any refused request, it is recorded, with the
secret masked in its URL, its headers and the log. A device that already
uses the proxy should open `http://teapot.invalid/` instead.

### Under enforcement and the policy lock

Under enforcement (the engine runs under playpen, or `--enforce`), the
command is always refused with exit 4 (`setup-enforced`). The refusal
happens before any socket is bound, whatever address is given. playpen lets
no inbound connection reach the sandbox. Copy the certificate with
`teapot ca export ./teapot-ca.pem` instead.

A locked policy (`--pass`, `--lock-policy`) does not refuse it. It changes
no pass, scope or destination the proxy may reach (decided for bn-1wcr,
owner question 9 of `notes/m6-5-layout.md`).

## Checking it on a real network

The test suite checks a non-loopback address only inside a private network
namespace on one machine (`crates/teapot/tests/cli/m6_5_proxy_setup.rs`).
To check it from a second device on an isolated LAN:

1. On the teapot machine, find its LAN address: `ip -br addr`.
2. `teapot proxy start --detach --listen <LAN address>:8080`.
3. `teapot proxy setup --address <LAN address> --minutes 5`, and confirm.
4. On the second device, open the printed URL. The page shows the same
   SHA-256 fingerprint as `teapot ca show`. `ca.pem` downloads.
5. On the second device, open `http://<LAN address>:<port>/` and a URL with
   one character of the secret changed. Both give an empty `404`.
6. On the second device, set the proxy to `<LAN address>:8080` and open a
   site. `teapot flows list` shows it. Then check that the setup URL itself
   gives a `403` (`loop-detected`) through the proxy.
7. `teapot proxy setup --stop`. The URL now refuses the connection.
