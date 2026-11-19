"""Minimal Chrome DevTools Protocol driver over --remote-debugging-pipe (plan 9.1):
JSON messages separated by NUL on the child's fds 3 (to Chromium) and 4 (from it).

    python3 -I cdp.py CHROME URL LINGER_SECS [chromium flags...]

Opens URL in a new tab, waits for the load event, prints the title and the
start of the page text, keeps the browser open LINGER_SECS more (so background
traffic after start-up shows up), then closes it with Browser.close.
"""

import json
import os
import select
import subprocess
import sys
import time

chrome, url, linger = sys.argv[1], sys.argv[2], float(sys.argv[3])
flags = sys.argv[4:]

to_r, to_w = os.pipe()  # we write, Chromium reads on fd 3
from_r, from_w = os.pipe()  # Chromium writes on fd 4, we read
t0 = time.monotonic()
proc = subprocess.Popen(
    ["sh", "-c", f'exec "$0" "$@" 3<&{to_r} 4>&{from_w}', chrome,
     *flags, "--remote-debugging-pipe", "about:blank"],
    pass_fds=(to_r, from_w),
    stdout=subprocess.DEVNULL,
)
os.close(to_r)
os.close(from_w)
buf = b""
next_id = 0


def log(msg):
    print(f"cdp {time.monotonic() - t0:6.2f}s {msg}", flush=True)


def send(method, params=None, session=None):
    global next_id
    next_id += 1
    msg = {"id": next_id, "method": method, "params": params or {}}
    if session:
        msg["sessionId"] = session
    os.write(to_w, json.dumps(msg).encode() + b"\0")
    return next_id


def recv(timeout):
    """One message, or None on timeout."""
    global buf
    end = time.monotonic() + timeout
    while b"\0" not in buf:
        left = end - time.monotonic()
        if left <= 0:
            return None
        r, _, _ = select.select([from_r], [], [], left)
        if not r:
            return None
        chunk = os.read(from_r, 1 << 20)
        if not chunk:
            raise SystemExit("cdp: Chromium closed the pipe")
        buf += chunk
    raw, buf = buf.split(b"\0", 1)
    return json.loads(raw)


def call(method, params=None, session=None, timeout=15):
    i = send(method, params, session)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        m = recv(end - time.monotonic())
        if m and m.get("id") == i:
            if "error" in m:
                raise SystemExit(f"cdp: {method} failed: {m['error']}")
            return m.get("result", {})
    raise SystemExit(f"cdp: {method} timed out")


try:
    v = call("Browser.getVersion")
    log(f"connected: {v.get('product')}")
    target = call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
    call("Page.enable", session=session)
    call("Page.navigate", {"url": url}, session=session)
    loaded = False
    end = time.monotonic() + 20
    while time.monotonic() < end:
        m = recv(end - time.monotonic())
        if m and m.get("method") == "Page.loadEventFired" and m.get("sessionId") == session:
            loaded = True
            break
    log(f"load event: {loaded}")
    r = call("Runtime.evaluate", {
        "expression": "location.href + ' | title=' + JSON.stringify(document.title) + ' | '"
                      " + (document.body ? document.body.innerText.slice(0, 120) : '')",
        "returnByValue": True}, session=session)
    log(f"page: {r.get('result', {}).get('value')!r}")
    if linger > 0:
        log(f"lingering {linger:.0f}s")
        end = time.monotonic() + linger
        while time.monotonic() < end:
            recv(end - time.monotonic())
        r = call("Runtime.evaluate", {"expression": "document.title", "returnByValue": True},
                 session=session)
        log(f"title after lingering: {r.get('result', {}).get('value')!r}")
    send("Browser.close")
    proc.wait(timeout=10)
    log(f"browser exited {proc.returncode}")
finally:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log(f"browser terminated {proc.returncode}")
