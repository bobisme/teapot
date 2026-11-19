# Spike 5: teapot under playpen

Bone bn-37t. Throwaway scripts; the evidence is the outputs below.

**Verdict: all five pass marks met.** The browser sandbox and the control socket both work inside playpen, so plan 1.5 point 4's condition for making enforcement the default is satisfied. One flag set change matters: a page that opens a WebRTC connection makes Chromium send UDP around the proxy unless two WebRTC flags are added. The flag that the obvious candidate list suggests for this (`--force-webrtc-ip-handling-policy`) does nothing on Chromium 147.

| Pass mark | Result |
|---|---|
| Zero dropped packets for a clean run, Chromium's background traffic included | **PASS.** Headless, 90 s open on example.com: 0 drops (run c11). Headed: 0 drops (c14). A WebRTC page with the final flags: 0 drops (c7 lab, c12 real network). |
| The destination is named for a deliberate stray request | **PASS.** `192.0.2.99 tcp port 8080`, `203.0.113.5 udp port 53` and others, by address, protocol and port (item 5). |
| Host-to-sandbox control socket: works or not, recorded | **WORKS** (item 2). |
| Chromium sandbox inside playpen: works or not, recorded | **WORKS**, headless and headed: renderers run with seccomp-bpf, their own PID and network namespaces and a nested user namespace (item 3). `--no-sandbox` was never used. |
| Chromium flag list for plan 9.1 confirmed, the resolver rule included | **CONFIRMED** with changes (item 4, "Final flag list"). |

## Set-up

- Machine as in spike 1 (Linux 7.2.8-arch1-2, Arch). pasta 2026_09_25.df90211, nftables 1.1.7, Landlock ABI 10.
- **playpen at `8d659a4`** (HEAD) and **hallpass at `df90119`** (HEAD). The existing `~/src/playpen/target/release/playpen` was built at 11:49 and HEAD was committed at 14:19, so it was older than HEAD. Both were built fresh, outside the repositories:
  `cargo build --release --locked --manifest-path ~/src/playpen/Cargo.toml --target-dir spikes/s5/scratch/playpen-target` (same for hallpass).
  `--locked` guarantees `Cargo.lock` is not written; `git status` in both repositories was empty before and after.
- `playpen doctor`: every check ok, on the host and inside the lab namespace below.
- Chromium: Playwright's Chrome for Testing 147.0.7727.15 at `~/.cache/ms-playwright/chromium-1217/chrome-linux64/chrome`. Nothing installed.
- The proxy is spike 1's (`spikes/s1`, rebuilt cold: 117.6 s, 11.5 GB peak RSS, as in spike 1).

### Changes to `spikes/s1` (all small, all opt-in)

1. `lib.rs`: with `SPIKE_LOG_DIAL=1`, the dialer resolves with `asupersync::net::lookup_all` (std `ToSocketAddrs`, so glibc `getaddrinfo`, on asupersync's blocking pool), logs the addresses, then connects to each with `TcpStream::connect(SocketAddr)` and logs the outcome, `io::ErrorKind`, raw errno and elapsed time. Without the variable, behaviour is unchanged.
2. `handler.rs`: a chunked response is buffered whole (its framing parsed, bytes untouched) and relayed. Before, it was answered with 502. This was needed so a browser could load example.com.
3. `bin/proxy.rs`: `--control PATH` binds a Unix socket on a plain thread. Each client sends one line and gets back `pong pid=<pid> <line>`.
4. `bin/origin.rs`: `--name NAME` adds a DNS name to the origin's certificate.

### Two network settings

- **Lab** (`lab.sh`, `lab-inner.sh`): `unshare -Urn` makes a private, unprivileged network namespace with dummy interfaces `d0` (10.99.0.1/24, default route) and `d1` (10.99.1.1/32). Spike 1's TLS origin listens on 10.99.1.1:8443. playpen then runs inside it, as uid 1000 again through a nested `unshare -U --map-user=1000`.
  - The lab cannot reach the real network.
  - The origin's address had to be on a second interface. pasta copies **every** address of the default-route interface into the sandbox, so with 10.99.1.1 on `d0` the sandbox treated it as its own address and got `ECONNREFUSED` locally (first t1 attempt).
  - For the same reason, **the host's LAN address does not work as a test destination**: inside the sandbox it is the sandbox's own address. That option was not used.
  - The lab pass is `lab.pass.toml`: 10.99.1.1 tcp/8443, `names = ["origin.s5.test"]`.
- **Real network**: the host's own namespace, with pass `web.pass.toml` listing example.com's two IPv4 addresses (104.20.23.154 and 172.66.147.243), tcp/443 only.
  - Total real traffic: 4 HTTPS page loads of `https://example.com/` (one curl, three Chromium runs: c3, c11, c14), plus one bare TCP handshake to 104.20.23.154:443 (t5). Nothing else left the machine. Chromium's background requests reached only the proxy, which could not resolve them.

Every run was `./run.sh NAME [lab] -- <playpen run args> -- <command>`, which adds `--report scratch/NAME-report.json` and prints the report's outcome and drop list. Absolute paths are shortened to `$S5` (this directory) below.

## 1. Proxy under playpen reaches a pinned name through the system resolver: PASS

```
EXTRA_ROOT=$S5/scratch/origin-ca.pem ./run.sh t1-lab lab -- --pass lab.pass.toml \
  --host origin.s5.test=10.99.1.1 -- $S5/t1-inside.sh https://origin.s5.test:8443/hello https://unpinned.s5.test:8443/hello
./run.sh t1-web -- --pass web.pass.toml --host example.com=104.20.23.154 -- $S5/t1-inside.sh https://example.com/
```

`t1-inside.sh` starts the proxy on 127.0.0.1:18080 inside the sandbox, with no `--pin`. curl, also inside the sandbox, uses the proxy.

```
--- /etc/hosts:
# generated by playpen: only names given with --host resolve
127.0.0.1	localhost 8o8-arch
::1	localhost 8o8-arch
10.99.1.1	origin.s5.test
--- getent hosts origin.s5.test: 10.99.1.1       origin.s5.test   exit=0
--- getent hosts example.com: exit=2
--- curl through the proxy: https://origin.s5.test:8443/hello
http=200 bytes=1024 time=0.002981s
--- curl through the proxy: https://unpinned.s5.test:8443/hello
curl: (56) ... unexpected eof while reading
dial origin.s5.test:8443 resolved to [10.99.1.1:8443] in 193.223µs
dial origin.s5.test:8443 -> 10.99.1.1:8443 connected in 213.764µs
dial unpinned.s5.test:8443 resolve FAILED after 53.311µs: kind=Uncategorized os=None failed to lookup address information: Name or service not known
playpen: no packets to unapproved destinations were dropped
```

Real network (`t1-web`):

```
dial example.com:443 resolved to [104.20.23.154:443] in 153.893µs
dial example.com:443 -> 104.20.23.154:443 connected in 11.509714ms
http=200 bytes=577   (chunked response relayed)
playpen: no packets to unapproved destinations were dropped
```

How it works:

- `--host` works through files. playpen writes a generated `/etc/hosts`, an `nsswitch.conf` with `hosts: files`, and a `resolv.conf` with no nameserver (`src/resolver.rs`).
- glibc `getaddrinfo` sees the pinned name, so asupersync's resolver does too. `lookup_all` is std `ToSocketAddrs` on the blocking pool. There is no DNS client of its own.
- An unpinned name fails at once (about 50 µs) with `EAI_NONAME`. In Rust that is `io::ErrorKind::Uncategorized` with no raw OS error and the message "Name or service not known". This is what teapot turns into "pin it: `teapot hosts add NAME=ADDR`".
- With no nameserver configured, glibc's fallback would be 127.0.0.1:53. That is loopback, so playpen would not count it (see item 4, strace).

## 2. Host-to-sandbox control socket: WORKS

```
./t2.sh exposed    # socket dir $XDG_RUNTIME_DIR/teapot-s5-ctl, passed with --expose
./t2.sh hidden     # same dir, not exposed
./t2.sh home       # socket dir under $HOME (scratch/ctl-home), not exposed
```

Each variant runs the proxy under playpen with `--control DIR/ctl.sock --listen 0.0.0.0:18080`. From the host, it then connects to the socket and to the TCP port. At the same time, a host-side socket `DIR/host.sock` tests the other direction.

```
===== exposed
host: socket path: srwxr-xr-x 1 bob bob 0 ... /run/user/1000/teapot-s5-ctl/ctl.sock
host: control exchange: b'pong pid=2 ping from host\n' in 0.1 ms
host: TCP connect to the proxy at 127.0.0.1:18080: ConnectionRefusedError [Errno 111] Connection refused
host: TCP connect to the proxy at 172.16.0.35:18080: ConnectionRefusedError [Errno 111] Connection refused
inside: connect to the host socket: b'hello from host\n'
===== hidden
inside: ls of the socket dir: ls: cannot access '/run/user/1000/teapot-s5-ctl': No such file or directory
thread 'main' panicked at src/bin/proxy.rs:305:45: bind control socket: ... NotFound
host: control exchange: FileNotFoundError: [Errno 2] No such file or directory
===== home
host: control exchange: b'pong pid=2 ping from host\n' in 0.1 ms
inside: connect to the host socket: PermissionError: [Errno 13] Permission denied
host: TCP connect to the proxy at ...: ConnectionRefusedError (both addresses)
```

(`pid=2`: the proxy is PID 2 in playpen's PID namespace.)

Why:

- **The mount namespace.** The runtime directory inside is a fresh, private tmpfs. A directory under it exists inside only if it is `--expose`d, which bind-mounts the host's directory back in. The exposed directory is the same inode on both sides, so a socket the sandbox binds there is visible to the host at once. Without `--expose`, the directory does not exist inside at all (`hidden`).
- **Landlock direction.** `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` restricts only `connect` *from* the sandbox to sockets created outside it. A host process connecting *in* is not in the Landlock domain, so nothing stops it. That is why the `home` variant works with no `--expose`, while the sandbox's own connect to the host's socket in the same directory is `EACCES`.
  - Consequence: `--expose` is needed only because the plan puts the socket under the runtime directory.
  - The flip side: `--expose DIR` also lets the sandbox connect to **any** host socket in DIR, so DIR must hold nothing but teapot's own socket.
- **Permissions.** The socket was created `srwxr-xr-x` (umask 022), owned by the user. The exchange works because it is the same uid. teapot should make the directory 0700 and the socket 0600 itself.
- **TCP from the host: refused**, as the plan assumes. The sandbox's listener is reachable neither on host loopback nor on the LAN address: pasta runs with `--tcp-ports none` and the namespace has no inbound path.

## 3. Chromium inside playpen with its own sandbox on: WORKS (headless and headed)

`chrome-inside.sh` starts the proxy inside the sandbox, then Chromium with:

- a throwaway profile in `scratch/`;
- `--proxy-server=http://127.0.0.1:18080`;
- the spike CA trusted **only** by SPKI pin: `--ignore-certificate-errors-spki-list=<base64 sha256 SPKI>`, computed with `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.

Chromium is driven by `cdp.py` over `--remote-debugging-pipe` (NUL-separated JSON on fds 3 and 4, the plan 9.1 design): `Target.createTarget`, `attachToTarget` with `flatten`, `Page.navigate`, wait for `Page.loadEventFired`, `Runtime.evaluate`, stay open N seconds, `Browser.close`. Six seconds in, the script lists every Chromium process in the sandbox with its seccomp mode and namespaces.

Headless, real network, final flags (c11):

```
FLAGSET=FULL ./run.sh c11-web-full-final -- --pass web.pass.toml --host example.com=104.20.23.154 -- \
  $S5/chrome-inside.sh $S5/scratch/c11 https://example.com/ 90
cdp   0.12s connected: Chrome/147.0.7727.15
cdp   0.33s load event: True
cdp   0.33s page: 'https://example.com/ | title="Example Domain" | This domain is for use in documentation examples ...'
chromium processes inside playpen (6 s in):
  pid=25   browser                seccomp=0 no_new_privs=1 pid:[4026534121] net:[4026534028] user:[4026534124]
  pid=33   zygote                 seccomp=0 no_new_privs=1 pid:[4026534121] net:[4026534028] user:[4026534124]
  pid=34   zygote                 seccomp=0 no_new_privs=1 pid:[4026534128] net:[4026534129] user:[4026534183]
  pid=59   gpu-process            seccomp=2 no_new_privs=1 pid:[4026534121] net:[4026534028] user:[4026534124]
  pid=61   network.NetworkService seccomp=2 no_new_privs=1 pid:[4026534121] net:[4026534028] user:[4026534124]
  pid=74   storage.StorageService seccomp=2 no_new_privs=1 pid:[4026534185] net:[4026534129] user:[4026534183]
  pid=116  renderer               seccomp=2 no_new_privs=1 pid:[4026534125] net:[4026534129] user:[4026534183]
  pid=117  renderer               seccomp=2 no_new_privs=1 pid:[4026534126] net:[4026534129] user:[4026534183]
  ...  (5 renderers, 2 brokers, crashpad handlers)
  this shell: pid:[4026534121] net:[4026534028] user:[4026534124]
cdp  90.40s browser exited 0
playpen: no packets to unapproved destinations were dropped
```

How to read the namespaces:

- The shell, the browser and the network service share playpen's namespaces: user 4026534124, network 4026534028.
- The sandboxed zygote, every renderer and the storage service are in a **nested user namespace** that Chromium made (4026534183), with an **empty network namespace** (4026534129) and **a PID namespace each**.
- Every child process runs **seccomp mode 2** (filter).

So Chromium's user-namespace sandbox and seccomp-bpf sandbox both start inside playpen's nested user namespace. playpen's `no_new_privs` and its lack of capabilities do not get in the way. No sandbox error appeared in any Chromium log; the only errors are D-Bus connects that Landlock refuses, and GPU/Vulkan probing.

**Headed** (`--display`), run once, window open about 7.5 s (c14):

```
HEADED=1 FLAGSET=FULL ./run.sh c14-web-headed -- --pass web.pass.toml --host example.com=104.20.23.154 --display -- \
  $S5/chrome-inside.sh $S5/scratch/c14 https://example.com/ 7
playpen: ... display exposed: /run/user/1000/wayland-1, /tmp/.X11-unix/X0
cdp   0.42s load event: True    page: 'https://example.com/ | title="Example Domain" | ...'
  renderers: seccomp=2, own pid namespaces, net:[4026534129], user:[4026534183]  (as headless)
cdp   7.55s browser exited 0
playpen: no packets to unapproved destinations were dropped
```

The headed run used the GPU (no `--disable-gpu`). Its GPU process ran under seccomp 2. The only new log line was `vaInitialize failed` (VA-API).

**Side findings on Chromium itself:**

- `--dump-dom` hangs with this Chrome for Testing 147, inside playpen and on the host alike, even for a `data:` URL with no network (the first runs, c0 and c1, were killed by timeout). It is not a playpen problem, and teapot does not use it: the CDP pipe loaded every page in 0.2 to 0.4 s.
- **Crashpad writes outside the profile.** `chrome_crashpad_handler` used `--database=~/.config/google-chrome-for-testing/Crash Reports` and rewrote `settings.dat` there, despite `--user-data-dir`. The directory already existed. teapot's "profile removed on exit" does not cover this. Not fixed here; a candidate fix to test in M1 is setting `XDG_CONFIG_HOME` for the child.
- Headless Chromium still tries the X display named by an inherited `DISPLAY` (strace, c15: `/tmp/.X11-unix/X0`, then TCP 127.0.0.1:6000 and [::1]:6000, all inside the sandbox's own loopback). teapot should clear `DISPLAY` and `WAYLAND_DISPLAY` for headless runs.
- Chromium connects to the system and session D-Bus sockets; Landlock refuses them (`Permission denied` and `No such file`). Under playpen D-Bus is therefore no side channel. Without playpen it would be reachable.

## 4. Background traffic, and the flag list

What playpen counts is traffic **around** the proxy: packets to non-loopback destinations the pass does not list. Separately, the proxy log shows Chromium's own background requests that go **through** the proxy as `CONNECT`s. They fail at the proxy because nothing resolves inside the sandbox.

| Run | Setting, page, time open | Flags beyond the base set | Drops (around the proxy) | CONNECTs through the proxy that were not the page |
|---|---|---|---|---|
| c2 | lab, origin page, 30 s | none | **0** | accounts.google.com ×4, android.clients.google.com ×2, redirector.gvt1.com ×1 |
| c3 | real, example.com, 30 s | none | **0** | accounts ×4, android.clients ×1, redirector.gvt1 ×1 |
| c0 | lab, origin page, about 170 s (hung dump-dom, then 30 s) | none | **0** | the above, plus update.googleapis.com and safebrowsing.googleapis.com |
| c4 | lab, `webrtc.html` (STUN to 192.0.2.7), 15 s | none | **22**: 192.0.2.7 udp/3478 ×12, 224.0.0.251 udp/5353 ×7 (mDNS), 224.0.0.22 igmp ×3 | as c2 |
| c13 | real, `webrtc.html`, 15 s | none | **22**, the same three | as c2 |
| c5 | lab, `webrtc.html` | FULL with only `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` | **22**, unchanged: the flag has no effect on 147 | accounts ×4, android.clients ×1 |
| c6 | lab, `webrtc.html` | FULL + `--webrtc-ip-handling-policy=disable_non_proxied_udp` | **3**: 224.0.0.22 igmp | accounts ×4, android.clients ×1 |
| c9 | lab, `webrtc.html` | only `--disable-features=WebRtcHideLocalIpsWithMdns` | **12**: 192.0.2.7 udp/3478 | as c2 |
| c8 | lab, `webrtc.html` | only MIN (both WebRTC flags) | **0** | as c2 |
| c7 | lab, `webrtc.html` | FULL, final | **0** | accounts ×4, android.clients ×1 |
| c12 | real, `webrtc.html` | FULL, final | **0** | (as c7) |
| **c11** | **real, example.com, 90 s** | **FULL, final** | **0** | accounts ×5, android.clients ×3 |
| c14 | real, example.com, headed, 7 s | FULL, final | **0** | accounts ×3, android.clients ×1 |
| c10 | lab, origin page, 30 s | an extra set (`--no-service-autorun`, `--password-store=basic`, more `--disable-features`); see `flags.sh` EXTRA | not the target | accounts ×4, android.clients ×2, **www.google.com ×2**. No better, abandoned |

The WebRTC page loads from `file://`, so only its STUN traffic is network. The IGMP packets are the kernel's membership report for the mDNS group that Chromium joins. playpen counts IGMP but leaves the IPv6 equivalent (MLD) uncounted on purpose (`ruleset.rs`). Disabling the mDNS feature removes the join.

**strace check (c15)** for traffic playpen cannot see. Base flags, lab, 20 s, every Chromium process traced with `connect`/`sendto`/`sendmsg` (`chrome-strace.sh`):

- **No connection to port 53 at all**, loopback included. Chromium with a fixed proxy resolves nothing itself.
- Its only non-loopback `connect` was a UDP `connect` to `[2001:4860:4860::8888]:443`, which is Chromium's IPv6-reachability probe. It sends no packet.
- Everything else went to the proxy (127.0.0.1:18080), to X11 over loopback, or to refused D-Bus sockets.

### Final flag list (for plan 9.1)

Always (function, not filtering):

```
--remote-debugging-pipe
--user-data-dir=<throwaway profile>
--proxy-server=http://127.0.0.1:<job listener port>
--proxy-bypass-list=<-loopback>            # loopback targets go through the proxy too
--ignore-certificate-errors-spki-list=<base64 sha256 of the teapot CA's SPKI>
--headless=new --disable-gpu              # headless only; headed omits both
```

**Required for zero drops** (measured: without them, a page with WebRTC sends UDP around the proxy):

```
--webrtc-ip-handling-policy=disable_non_proxied_udp
--disable-features=WebRtcHideLocalIpsWithMdns   # merged into the one --disable-features below
```

Background noise through the proxy. Not needed for zero drops (base runs had none), but they remove the component updater (redirector.gvt1.com), update.googleapis.com and safebrowsing.googleapis.com:

```
--disable-background-networking --disable-component-update --disable-sync
--no-first-run --no-default-browser-check --disable-default-apps
--disable-domain-reliability --disable-client-side-phishing-detection --metrics-recording-only
--disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate,WebRtcHideLocalIpsWithMdns
```

Defence in depth. Not observed to be necessary (strace shows no resolution and no QUIC with a fixed HTTP proxy). Kept because they cost nothing and cover teapot running without playpen:

```
--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1
--disable-quic
```

Dropped: `--force-webrtc-ip-handling-policy=...` has no effect on 147 (c5).

Notes:

- All disabled features go in **one** `--disable-features`: Chromium keeps one value per switch, the last one given. That is known Chromium behaviour, not measured here. `browser.args` from the user config must be merged the same way, not appended.
- Even with every flag tried, **accounts.google.com and android.clients.google.com still arrive at the proxy** as `CONNECT`s, 1 to 5 of each per run. They never go around it. The job's own listener (9.1) refuses them as out-of-scope originated traffic, and they must not count against the job's budget or appear as findings. Under playpen they cannot resolve anyway.
- Name the flags by what Chromium 147 does, and re-check them when the minimum Chromium version moves. Chromium renames and removes WebRTC switches.

## 5. A deliberate stray request is named: PASS

```
./run.sh t5-stray -- --pass web.pass.toml -- $S5/t5-inside.sh
curl: (7) Failed to connect to 192.0.2.99:8080 after 0 ms: Could not connect to server
curl: (7) Failed to connect to 104.20.23.154:8443 after 0 ms: Could not connect to server
t5-inside.sh: line 12: echo: write error: Operation not permitted        # UDP to 203.0.113.5:53
...
playpen: WARNING: 7 packet(s) to UNAPPROVED destinations were dropped.
playpen: The command tried to reach places nobody approved:
playpen:   104.20.23.154 tcp port 8443: 3 packet(s)
playpen:   192.0.2.50 tcp port 443: 2 packet(s)
playpen:   192.0.2.99 tcp port 8080: 1 packet(s)
playpen:   203.0.113.5 udp port 53: 1 packet(s)
```

The JSON report has the same list: `"dropped": {"packets": 7, "destinations": [{"address": "104.20.23.154", "protocol": "tcp", "port": 8443, "packets": 3}, ...]}`. An address the pass lists, on a port it does not (104.20.23.154:8443), is named the same way.

## 6. What a blocked connect looks like: immediate `EHOSTUNREACH`

Same run. A blocking Python `connect`, and spike 1's proxy (asupersync `TcpStream::connect`):

```
connect 192.0.2.50:443: errno=113 (EHOSTUNREACH) No route to host in 0.04 ms
connect 104.20.23.154:8443: errno=113 (EHOSTUNREACH) No route to host in 0.01 ms
connect 2001:db8::1:443: errno=101 (ENETUNREACH) Network is unreachable in 0.01 ms
connect 104.20.23.154:443: CONNECTED (listed destination) in 11.54 ms
dial 192.0.2.50:443 -> 192.0.2.50:443 FAILED in 27.18µs: kind=HostUnreachable os=Some(113) No route to host (os error 113)
dial 104.20.23.154:8443 -> 104.20.23.154:8443 FAILED in 41.682µs: kind=HostUnreachable os=Some(113)
dial 2001:db8::1:443 -> [2001:db8::1]:443 FAILED in 16.615µs: kind=NetworkUnreachable os=Some(101) Network is unreachable (os error 101)
```

What the errors mean:

- **TCP to an unlisted address, or to a listed address on an unlisted port:** `EHOSTUNREACH` (113; `io::ErrorKind::HostUnreachable`) within 0.1 ms. This comes from playpen's `reject with icmpx admin-prohibited`. A dead host instead takes the connect timeout, and a closed port gives `ECONNREFUSED`, so the classification is unambiguous.
- **IPv6, when the sandbox has no IPv6 route** (this machine has no global IPv6 default route): `ENETUNREACH` (101) at once. No packet is sent, so **playpen does not count it**.
- **UDP send to an unlisted address:** `EPERM` (1).
- **An unpinned name** (item 1): `EAI_NONAME`, not a socket error.

## 7. Lifecycle: revocation and window end

```
./t7.sh revoke    # copy of web.pass.toml; 3 s after start, edit in place to revoked = true
./t7.sh expire    # copy with valid_until = start + 8 s
```

The command is `sigwatch.sh`, which timestamps every signal and ignores SIGTERM. Times are relative to the edit or the window end:

```
== revoke
  -2.992 s  start pid=2
  +0.000 s  host: pass edited to revoked = true
  +1.038 s  got SIGTERM (ignored)
  +4.012 s  host: playpen exited 137
playpen: the pass no longer permits anything (revoked): the owner revoked this pass (spike 5 revocation test); stop. Nothing more is permitted under it; sending SIGTERM to the command (SIGKILL in 3 s)
playpen: command was killed by signal 9
report: {'signal': 9, 'stopped_by_pass': True, 'stop_reason': 'the pass no longer permits anything (revoked): ...', 'playpen_exit_status': 137}
== expire
  -7.017 s  start pid=2
  +0.000 s  host: window ends (2026-11-19T20:51:14Z)
  +0.038 s  got SIGTERM (ignored)
  +3.006 s  host: playpen exited 137
playpen: the approval ended at 2026-11-19T20:51:14Z; sending SIGTERM to the command (SIGKILL in 3 s)
report: {'signal': 9, 'stopped_by_until': True, 'stop_reason': 'the approval ended at 2026-11-19T20:51:14Z', 'playpen_exit_status': 137}
```

- **Revocation** is seen at the next 2-second re-read: SIGTERM 1.0 s after this edit, at most about 2 s after any edit. SIGKILL follows exactly 3 s later.
- **Window end** is a timer, not the poll: SIGTERM 38 ms after `valid_until`, SIGKILL 3 s later.
- playpen exits 137 when it had to kill the command.

**Names (8d659a4).** At start, playpen at HEAD prints a NOTE when a destination in use lists `names`. From `t1-lab`:

```
playpen: NOTE: the pass approves these destinations only for the listed host names: origin (origin.s5.test). playpen filters addresses and ports and cannot see the name inside a request, so it does NOT enforce this; the command must send only those names
```

Its rules are unchanged: it still allows the address. This confirms plan 9.5: "playpen sees packets and cannot enforce names; under enforcement this rule is still teapot's alone."

## Consequences for `notes/plan.md`

**1.5 point 4 (enforcement default).** Both conditions the plan set are now met: Chromium's sandbox works inside playpen, and a host client reaches the sandboxed engine's control socket. Zero drops is reachable with the flag list above.

- Recommendation: **enforcement becomes the default whenever a pass is attached, `playpen doctor` passes and the platform is Linux**, with `--no-enforce` to opt out. It can be the default from the first release of `--enforce` (M1); there is no reason to stage it as opt-in first.
- Keep the stated costs: no DNS (pin names), `pass.relay` forced to `block`, nothing outside reaches the proxy.

**9.1 (browser).**

- Replace "the exact flag set is fixed in spike 5" with the final list above, and say that the two WebRTC flags are what keeps a page from sending UDP around the proxy.
- Say that all features go in one `--disable-features` (user `browser.args` merged, not appended).
- Say that a few Google requests (accounts.google.com, android.clients.google.com) still reach the job's listener and are refused there.
- Add: clear `DISPLAY` and `WAYLAND_DISPLAY` for headless; crashpad writes under `~/.config/<product>/Crash Reports` regardless of `--user-data-dir`, to be redirected (to test in M1).
- "The browser's own sandbox stays on": confirmed possible under playpen. The `--unsafe-no-sandbox` escape stays as written but has no known use under playpen on this kernel.

**9.5 "Under playpen" table.**

- The "control socket … To be confirmed by spike" row is confirmed. Add three points:
  - The host connects in through the exposed directory with nothing else needed. Landlock limits only the sandbox's own outward connects.
  - `--expose DIR` also opens DIR to the sandbox, so DIR must be a fresh per-engine directory, 0700, holding only teapot's socket (0600).
  - A socket outside the runtime directory would work without `--expose`. The plan's location is still the right one, because clients find it by project ID.
- The "blocked connect" row: `EHOSTUNREACH` (os error 113) at once for TCP; also `ENETUNREACH` (101) for IPv6 when the sandbox has no IPv6 route, which playpen does not count as a drop; and `EPERM` for UDP. All three are `egress-blocked` after teapot's own gate allowed the address.
- The "no DNS" row: an unpinned name fails with `EAI_NONAME` within about 50 µs. Keep the "pin it" message.
- The "Revocation" row: SIGTERM arrives up to about 2 s after a revoking edit (measured 1.0 s) and within 40 ms of `valid_until`; SIGKILL 3 s later; playpen exits 137.
  - At window end playpen is punctual, so teapot's "stop itself first" needs its own stop scheduled before `valid_until` (for example, 2 s early), not only its 1-second re-read.
  - On revocation, teapot's 1 s re-read usually but not always beats playpen's 2 s poll. The SIGTERM path (flush, exit within 3 s) must therefore be complete on its own.
- The "Not yet known, and added to M0" paragraph can be deleted: both questions are answered.
- New point for 9.5 or 12: on this machine playpen's sandbox copies the host's LAN address, so the host's own LAN services are **not** reachable as a "local" destination from inside. Local practice targets stay outside enforcement (as the plan already says for loopback).

## Consequences for the M1 bones

**`--enforce` launcher.** Build:

- An `exec` of `playpen run --pass <attached pass> [--only …] --host <each pinned name>=<addr> --expose <$XDG_RUNTIME_DIR/teapot/<project-id>> --report .teapot/playpen-report.json [--display] -- teapot …`.
- The launcher creates the expose directory (0700) on the host first, because inside the sandbox it cannot be created.
- The engine binds its socket there (0600).
- After exit, read the report: print the drop list; treat exit 137 with `stopped_by_pass` or `stopped_by_until` as a stop by the owner, with the reason.
- A SIGTERM handler that stops traffic and flushes within 3 s.
- The classifier: `EHOSTUNREACH`, `ENETUNREACH` and `EPERM` become `egress-blocked`; `EAI_NONAME` becomes "pin it".
- Add `--display` only for a headed browser.

Do not build:

- a TCP control channel or any inbound port (the sandbox cannot accept from outside);
- a DNS client or resolver inside teapot for the sandbox (glibc with playpen's hosts file is enough);
- any `--no-sandbox` fallback;
- `proxy qr` or `oob serve` under enforcement.

**`teapot browser` and browser-mode crawl.** Build:

- Chromium driven over `--remote-debugging-pipe`. `cdp.py` is a working 120-line reference: createTarget, attach with flatten, navigate, loadEventFired, evaluate, Browser.close.
- The flag list above.
- SPKI pin of the teapot CA.
- A throwaway profile.
- Headless: clear `DISPLAY` and `WAYLAND_DISPLAY`.
- Refuse the leftover Google `CONNECT`s at the job listener without logging them as target traffic.
- `doctor`: also check that the found Chromium starts its sandbox (renderer seccomp 2 can be read from `/proc`, as `chrome-inside.sh` does).

Do not build: a WebSocket CDP client, or a fallback that drops the sandbox.

## Not done, and limits

- **Headed mode ran once** (about 7.5 s), against example.com. No headed run against the lab, and none with the WebRTC page.
- **Chromium's `chrome://sandbox` page** could not be read, because `--dump-dom` hangs in this build. The sandbox evidence is `/proc` (seccomp mode, namespaces), which is stronger anyway.
- **Through-proxy noise.** No flag found that removes accounts.google.com and android.clients.google.com. These are not drops.
- **Crashpad's write to `~/.config/google-chrome-for-testing`** happened in every Chromium run (it rewrote `settings.dat` in an existing directory). It was not prevented, and no fix was tested.
- **No IPv6 destination test.** This machine has no IPv6 default route, so IPv6 behaviour was seen only as `ENETUNREACH`.
- **Only Chrome for Testing 147** was used (Playwright's build); no distribution Chromium, Chrome, Brave or Edge.
- **Chromium was not tested under playpen without a proxy.**
- **Leftovers.** The throwaway profiles and logs remain in `spikes/s5/scratch/` (git-ignored). A safety hook refuses `rm -rf` on them, so they were left in place.
- **Processes and listeners.** After the runs, no process from this spike remained. One leftover `host.sock` from the `hidden` variant was removed by hand, and `t2.sh` was fixed to remove it. No listener remained on 18080, 18081 or 8443. The lab namespace and its dummy interfaces vanish with `unshare`.

## Files

- `lab.sh`, `lab-inner.sh`: the unprivileged lab namespace and origin.
- `run.sh`: wraps one `playpen run` with `--report` and prints the outcome.
- `env.sh`: paths.
- `lab.pass.toml`, `web.pass.toml`: the test passes (mode 0600 is required; git does not keep it, so run `chmod 600 *.pass.toml` after checkout).
- `t1-inside.sh`: item 1.
- `t2.sh`: item 2.
- `chrome-inside.sh`, `cdp.py`, `flags.sh`, `webrtc.html`, `chrome-strace.sh`: items 3 and 4.
- `t5-inside.sh`: items 5 and 6.
- `t7.sh`, `sigwatch.sh`: item 7.
