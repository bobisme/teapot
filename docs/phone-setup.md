# Phone setup

A phone or another device must trust teapot's root certificate before
teapot can read its HTTPS traffic. There are two ways to get the
certificate onto it.

- **Through the proxy.** Point the device's HTTP proxy at teapot, then open
  `http://teapot.invalid/`. teapot answers that name itself.
- **Directly.** `teapot proxy setup` serves the same page on an address of
  this machine, for a device that does not use the proxy yet.
  `teapot proxy qr` shows its URL as a QR code, so the phone's camera can
  open it.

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
Open it on the device, or scan it with `teapot proxy qr`. The path holds 256
random bits. The URL is shown only in this reply and by `teapot proxy qr`.
It is not in `teapot proxy status`, the log or the audit log. teapot masks the secret (`[REDACTED---]`, same length) in everything it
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

The page names the proxy address and the SHA-256 fingerprint of the
certificate. If the proxy listens on every interface (`0.0.0.0` or `::`),
the page names the setup address with the proxy's port.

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

## `teapot proxy qr`

`teapot proxy qr` prints the URL of the running setup listener as a QR code.
Scan it with the phone's camera. The engine gives the URL, the proxy
address and the fingerprint of the listener that is bound now. Nothing is
worked out again in the CLI.

- With no setup listener open, it fails with exit 2 (`setup-not-running`).
  The fix is `teapot proxy setup --address ...`.
- In colour, the code is black on white with a margin of 4 modules, so it
  scans on a dark and on a light terminal.
- Without colour (`--no-color`, `NO_COLOR`, `--format text`), teapot cannot
  know the background. It draws the light modules and leaves the dark ones
  blank, which is right on a dark terminal. Add `--invert` on a light one.
- `--json` gives the URL, the address, the expiry, the proxy address, the
  fingerprint and the modules (`code.rows`: one string of `1` for dark and
  `0` for light per row, without the margin).
- It prints the secret URL on standard output. That is its purpose. The
  audit log records the command, never the URL. Scripts (`t.cmd`) cannot
  call it.

### On the device

After the scan, the page offers the certificate. Then:

- **Android.** Download `teapot-ca.crt`. Install it in Settings, Security,
  Encryption & credentials, Install a certificate, CA certificate. Set the
  proxy in the Wi-Fi network's settings: Advanced, Proxy, Manual. Most apps
  ignore user certificates. Browsers that use them still work.
- **iOS.** Download the profile and install it in Settings. Then switch the
  root on in Settings, General, About, Certificate Trust Settings. Set the
  proxy in Settings, Wi-Fi, the network, Configure Proxy, Manual.
- **A desktop.** Install `teapot-ca.pem` in the browser or the system store.
  On the machine with teapot, `teapot ca install` prints the steps. Set the
  HTTP and HTTPS proxy to the proxy address.

On every device, compare the fingerprint on the page with `teapot ca show`
before you trust the certificate. Remove it when the test is over
(`teapot ca removal` lists how).

The device and the computer teapot runs on must agree on the date and time.
teapot's certificates for sites last a week: a device that is more than a day
behind the computer, or more than 3 to 6 days ahead of it, refuses them. It then shows a certificate or clock error, and the
flow in teapot has `client-rejected-certificate`.

### Under enforcement

Under enforcement, `teapot proxy qr` is refused like `teapot proxy setup`:
exit 4, `setup-enforced`. This is so whatever address you mean, also a LAN
address the device could reach. No setup listener can run in the sandbox.
Copy the certificate with `teapot ca export ./teapot-ca.pem` instead.

## Checking it on a real network

The test suite checks a non-loopback address only inside a private network
namespace on one machine (`crates/teapot/tests/cli/m6_5_proxy_setup.rs` and
`m6_5_proxy_qr.rs`). The QR code is decoded there by an independent decoder,
and `curl` fetches the decoded URL. A scan by a real phone on the release
platform is part of release qualification (bn-23n5).
To check it from a second device on an isolated LAN:

1. On the teapot machine, find its LAN address: `ip -br addr`.
2. `teapot proxy start --detach --listen <LAN address>:8080`.
3. `teapot proxy setup --address <LAN address> --minutes 5`, and confirm.
4. `teapot proxy qr`. Scan the code with the second device's camera, or
   open the printed URL. The page shows the same SHA-256 fingerprint as
   `teapot ca show` and the proxy address. `ca.pem` downloads.
5. On the second device, open `http://<LAN address>:<port>/` and a URL with
   one character of the secret changed. Both give an empty `404`.
6. On the second device, set the proxy to `<LAN address>:8080` and open a
   site. `teapot flows list` shows it. Then check that the setup URL itself
   gives a `403` (`loop-detected`) through the proxy.
7. `teapot proxy setup --stop`. The URL now refuses the connection.
