#!/usr/bin/env python3
"""Records the TLS ClientHellos of a real browser, or of teapot, on loopback.

Run it in a network namespace of its own, which has no route out:

  unshare -Urn python3 capture.py browser LABEL /path/to/chrome-or-firefox [FLAG ...]
  unshare -Urn python3 capture.py teapot LABEL /path/to/teapot USER_AGENT

It prints one line a hello, as in hellos.txt: LABEL | KIND | HEX. KIND is
`https` (a page) or `wss` (a new WebSocket connection from an http page).
It stops at once when anything but loopback can be reached.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

NAME = "sni.test"


def isolated():
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    links = subprocess.run(["ip", "-br", "link"], capture_output=True, text=True, check=True)
    names = [line.split()[0] for line in links.stdout.splitlines()]
    if names != ["lo"]:
        sys.exit(f"not isolated: interfaces {names}; run under `unshare -Urn`")
    for family, address in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            try:
                probe.connect((address, 9))
            except OSError:
                continue
        sys.exit(f"not isolated: there is a route to {address}")


def serve(port, handle):
    server = socket.create_server(("127.0.0.1", port))

    def run():
        while True:
            peer, _ = server.accept()
            peer.settimeout(3)
            try:
                handle(peer)
            except OSError:
                pass
            peer.close()

    threading.Thread(target=run, daemon=True).start()


def recorder(hellos):
    """Keeps the first TLS record, then closes: no handshake completes."""

    def handle(peer):
        data = b""
        while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
            piece = peer.recv(65536)
            if not piece:
                return
            data += piece
        if data[0] == 0x16:
            hellos.append(data[: 5 + int.from_bytes(data[3:5], "big")])

    return handle


def websocket_page(peer):
    peer.recv(65536)
    body = f'<script>new WebSocket("wss://{NAME}:4444/ws")</script>'.encode()
    head = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\n"
    peer.sendall(head.encode() + b"Connection: close\r\n\r\n" + body)


def wait_for(hellos, count, seconds):
    end = time.time() + seconds
    while len(hellos) < count and time.time() < end:
        time.sleep(0.2)


def browser(binary, flags, url, hellos, home):
    env = dict(os.environ, HOME=home, XDG_CONFIG_HOME=home, XDG_CACHE_HOME=home)
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    if "firefox" in os.path.basename(binary):
        prefs = {
            "network.dns.forceResolve": "127.0.0.1",
            "network.trr.mode": 5,
            "network.proxy.type": 0,
            "app.update.enabled": False,
            "datareporting.policy.dataSubmissionEnabled": False,
            "network.captive-portal-service.enabled": False,
            "network.connectivity-service.enabled": False,
            "dom.security.https_first": False,
        }
        with open(os.path.join(home, "user.js"), "w") as f:
            for key, value in prefs.items():
                f.write(f"user_pref({json.dumps(key)}, {json.dumps(value)});\n")
        command = [binary, "--headless", "--no-remote", "--profile", home, *flags, url]
    else:
        command = [
            binary, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
            "--disable-background-networking", "--disable-component-update",
            "--host-resolver-rules=MAP * 127.0.0.1", f"--user-data-dir={home}", *flags, url,
        ]
    process = subprocess.Popen(
        command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    wait_for(hellos, len(hellos) + 1, 25)
    time.sleep(1)
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(8)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def teapot(binary, user_agent, hellos, home):
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "XDG_RUNTIME_DIR": home}
    project = os.path.join(home, "project")
    os.mkdir(project)

    def run(*args, check=True):
        return subprocess.run(
            [binary, *args], cwd=project, env=env, check=check, capture_output=True, text=True
        )

    run("projects", "init", ".")
    run("scope", "add", NAME)
    run("hosts", "add", f"{NAME}=127.0.0.1")
    run("upstream", "backend", "set", NAME, "impersonate")
    run("proxy", "start", "--detach", "--listen", "127.0.0.1:0")
    try:
        sent = run("requests", "send", "--http2", "GET", f"https://{NAME}:4443/",
                   "-H", f"User-Agent: {user_agent}", check=False)
        wait_for(hellos, 1, 5)
        if not hellos:
            sys.exit(f"teapot sent no hello: {sent.stderr.strip()}")
    finally:
        run("proxy", "stop", check=False)


def main():
    if len(sys.argv) < 4 or sys.argv[1] not in ("browser", "teapot"):
        sys.exit(__doc__)
    what, label, binary, *rest = sys.argv[1:]
    isolated()
    https, wss = [], []
    serve(4443, recorder(https))
    serve(4444, recorder(wss))
    serve(8080, websocket_page)
    with tempfile.TemporaryDirectory(prefix="hello-", ignore_cleanup_errors=True) as top:
        if what == "teapot":
            teapot(binary, rest[0], https, top)
        else:
            for n, (url, sink) in enumerate(
                [(f"https://{NAME}:4443/", https), (f"http://{NAME}:8080/", wss)]
            ):
                home = os.path.join(top, str(n))
                os.mkdir(home)
                browser(binary, rest, url, sink, home)
    for kind, hellos in (("https", https), ("wss", wss)):
        for hello in hellos[:3]:
            print(f"{label} | {kind} | {hello.hex()}")


main()
