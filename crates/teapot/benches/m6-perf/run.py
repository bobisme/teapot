"""Bounded Linux release measurements against private loopback fixtures."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import select
import shlex
import signal
import socket
import statistics
import subprocess
import tempfile
import time
from urllib.parse import urlsplit


HOST = "127.0.0.1"
TIMEOUT = 10
FAMILY_TIMEOUT = 240
HERE = Path(__file__).resolve().parent


def report(**data):
    print(json.dumps(data, sort_keys=True), flush=True)


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def child_env(root):
    return {"PATH": os.environ["PATH"], "HOME": str(root), "LC_ALL": "C"}


def loopback_url(url, scheme):
    parsed = urlsplit(url)
    require(
        parsed.scheme == scheme
        and parsed.hostname is not None
        and ipaddress.ip_address(parsed.hostname).is_loopback
        and parsed.port is not None
        and not parsed.username
        and not parsed.password
        and not parsed.path
        and not parsed.query
        and not parsed.fragment,
        f"unexpected fixture address {url}",
    )
    return url


@contextmanager
def origin(root, command, ready_lines):
    with subprocess.Popen(command, env=child_env(root), stdout=subprocess.PIPE) as process:
        try:
            pending = b""
            end = time.monotonic() + TIMEOUT
            while pending.count(b"\n") < ready_lines:
                timeout = max(0, end - time.monotonic())
                require(select.select([process.stdout], [], [], timeout)[0], "origin startup timed out")
                block = os.read(process.stdout.fileno(), 4096)
                require(block and len(pending) < 4096, "invalid origin startup output")
                pending += block
            yield pending.decode().splitlines()
        finally:
            process.terminate()
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@contextmanager
def testbed(root, binary):
    ca = root / "testbed.pem"
    with origin(root, [binary, "--bind", HOST, "--ca-out", ca], 2) as lines:
        urls = dict(line.split() for line in lines)
        yield loopback_url(urls["plain"], "http"), loopback_url(urls["tls"], "https"), ca


@contextmanager
def http2_origin(root):
    ca_key, ca = root / "ca.key", root / "origin-ca.pem"
    key, request, cert = root / "leaf.key", root / "leaf.csr", root / "origin.pem"
    ec_key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc"]
    commands = [
        ["req", "-x509", *ec_key, "-days", "1", "-subj", "/CN=Teapot M6 performance CA",
         "-keyout", ca_key, "-out", ca],
        ["req", "-new", *ec_key, "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", key, "-out", request],
        ["x509", "-req", "-in", request, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
         "-days", "1", "-copy_extensions", "copy", "-out", cert],
    ]
    for command in commands:
        subprocess.run(["openssl", *command], env=child_env(root), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=TIMEOUT)
    with origin(root, ["node", HERE / "origin.mjs", key, cert], 1) as lines:
        yield loopback_url(lines[0], "https"), ca


class Project:
    def __init__(self, root, binary, origin_ca, config, scope):
        self.root = root
        self.binary = binary
        self.env = child_env(root)
        # The control socket needs a short runtime path. Bulk data stays
        # in the disk-backed project scratch.
        runtime = tempfile.TemporaryDirectory(prefix="tp6-", dir="/tmp")
        self.runtime = runtime
        self.env.update(XDG_RUNTIME_DIR=runtime.name, SSL_CERT_FILE=str(origin_ca))
        self.project = root / "p"
        store = self.project / ".teapot"
        try:
            store.mkdir(mode=0o700, parents=True)
            (store / "config.toml").write_text(config)
            engine = self.cli("proxy", "start", "--no-enforce", "--detach", "--listen", f"{HOST}:0")["proxy"]["engine"]
            self.pid = engine["pid"]
            self.proxy = loopback_url("http://" + engine["listener"], "http")
            self.ca = next(root.rglob("teapot-ca.pem"))
            if scope:
                self.cli("scope", "add", scope)
        except BaseException:
            self.close()
            raise

    def cli(self, *args):
        command = [self.binary, "--project", self.project, *args, "--json"]
        child = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=30)
        require(child.returncode == 0, f"{shlex.join(map(str, command))}: {child.stdout}{child.stderr}")
        return json.loads(child.stdout.splitlines()[-1])

    def close(self):
        try:
            if hasattr(self, "pid"):
                try:
                    self.cli("proxy", "stop")
                except Exception:
                    # This PID is from the engine started for this private project.
                    try:
                        os.kill(self.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    raise
        finally:
            self.runtime.cleanup()

    def rss(self, field):
        status = Path(f"/proc/{self.pid}/status").read_text().splitlines()
        return int(next(line for line in status if line.startswith(field + ":")).split()[1])

    def flow(self, path, state="complete"):
        # The asynchronous capture writer has to publish the flow first.
        end = time.monotonic() + TIMEOUT
        while time.monotonic() < end:
            flows = self.cli("flows", "list", f"path:{path} and state:{state}", "--limit", "1")["flows"]
            if flows:
                return self.cli("flows", "show", str(flows[0]["id"]))["flow"]
            time.sleep(0.1)
        raise RuntimeError(f"no {state} capture for {path}")


@contextmanager
def project(root, binary, ca, config="", scope=None):
    with tempfile.TemporaryDirectory(dir=root, prefix="case-") as scratch:
        engine = Project(Path(scratch), binary, ca, config, scope)
        try:
            yield engine
        finally:
            engine.close()


def oha(engine, url, count, connections, version, streams=1, require_all=True):
    command = ["oha", "-n", str(count), "-c", str(connections), "-p", str(streams),
               "-t", "10s", "--output-format", "json", "--http-version", version,
               "-x", engine.proxy, "--cacert", engine.ca, url]
    result = json.loads(subprocess.check_output(command, env=engine.env, timeout=60))
    status = result["statusCodeDistribution"]
    errors = result["errorDistribution"]
    if require_all:
        require(status == {"200": count} and not errors, (status, errors))
    return status, errors, result["summary"]["total"]


def http2(root, args):
    cases = [
        ("h1-serial", "1.1", "1.1", 1, 1),
        ("h2-100-stream-burst", "2", "2.0", 1, 100),
        ("h2-multiplexed", "2", "2.0", 1, 100),
        ("h1-equal-request-concurrency", "1.1", "1.1", 100, 1),
        ("h1-many-connections", "1.1", "1.1", 16, 1),
        ("h1-to-h2-many-connections", "1.1", "2.0", 16, 1),
        ("h2-many-connections", "2", "2.0", 16, 1),
    ]
    if args.smoke:
        cases = [case for case in cases if case[0] != "h2-multiplexed"]
    with http2_origin(root) as (url, ca):
        for trial in range(args.trials):
            origin_order = cases[trial % len(cases):] + cases[:trial % len(cases)]
            for label, protocol, upstream, connections, streams in origin_order:
                count = 100 if args.smoke or label == "h2-100-stream-burst" else 3000
                config = "[proxy]\nhttp2 = false\n" if upstream == "1.1" else ""
                with project(root, args.native, ca, config=config) as engine:
                    target = f"{url}/hello?upstream={upstream}"
                    oha(engine, target, 100, connections, protocol)
                    status, errors, elapsed = oha(
                        engine, target, count, connections, protocol, streams, require_all=False,
                    )
                    flow = engine.flow("/hello")
                    version = "HTTP/2" if protocol == "2" else "HTTP/1.1"
                    require(flow.get("http_version") == version, flow)
                    require(protocol != "2" or flow.get("h2_stream", 0) > 0, flow)
                    require(set(status) <= {"200"}, f"{label}: unexpected HTTP statuses {status}")
                    completed = status.get("200", 0)
                    report(case=label, trial=trial + 1, requests=count, connections=connections,
                           workers_per_connection=streams, client_http=version,
                           origin_http=upstream, requests_per_second=completed / elapsed,
                           completed=completed, errors=errors)
                    if args.smoke:
                        require(completed == count and not errors, (status, errors))


def masked_frame(opcode, payload):
    mask = os.urandom(4)
    return (bytes((0x80 | opcode, 0x80 | len(payload))) + mask
            + bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload)))


def websocket_echo(engine, url, count, window):
    endpoint = urlsplit(url)
    proxy = urlsplit(engine.proxy)
    # Each echo carries a sequence number so a drop, duplicate, or
    # reordering fails the run. Prepare masked wire bytes before timing.
    key = base64.b64encode(os.urandom(16))
    accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    messages = [f"{index:08x}".encode() + b"x" * 56 for index in range(count)]
    frames = [masked_frame(1, payload) for payload in messages]
    with socket.create_connection((proxy.hostname, proxy.port), timeout=TIMEOUT) as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with client.makefile("rb") as incoming:
            client.sendall(
                f"GET {url}/ws HTTP/1.1\r\nHost: {endpoint.netloc}\r\n"
                "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                .encode() + b"Sec-WebSocket-Key: " + key + b"\r\n\r\n"
            )
            require(incoming.readline(1024).split()[1:2] == [b"101"], "WebSocket upgrade failed")
            headers = http.client.parse_headers(incoming)
            require(headers.get("Sec-WebSocket-Accept") == accept.decode(), "invalid WebSocket accept")

            start = time.monotonic()
            for offset in range(0, count, window):
                client.sendall(b"".join(frames[offset:offset + window]))
                for payload in messages[offset:offset + window]:
                    require(incoming.read(66) == b"\x81\x40" + payload, "incorrect WebSocket echo")
            elapsed = time.monotonic() - start
            client.sendall(masked_frame(8, b"\x03\xe8"))
            require(incoming.read(4) == b"\x88\x02\x03\xe8", "WebSocket close failed")
    return count / elapsed


def websocket(root, args):
    rule = '''
[intercept]
enabled = true

[[intercept.websocket-rules]]
name = "payload-miss"
filter = "host:127.0.0.1"
direction = "both"
opcode = "text"
payload-contains = "never-on-wire"
'''
    count, window = (128 if args.smoke else 4000), 32
    with testbed(root, args.testbed) as (plain, _, ca):
        for trial in range(args.trials):
            for with_rule in (bool(trial % 2), not bool(trial % 2)):
                with project(root, args.native, ca, config=rule if with_rule else "", scope=HOST) as engine:
                    websocket_echo(engine, plain, 128, window)
                    rate = websocket_echo(engine, plain, count, window)
                    report(case="ws-payload-miss" if with_rule else "ws-no-rule", trial=trial + 1,
                           echoes=count, payload_bytes=64, window=window, echoes_per_second=rate)


def curl_tunnels(engine, origin_url, ca, proxy, count):
    # One curl process avoids charging fork/exec per connection. Forbid
    # reuse so every transfer includes SOCKS5 or HTTP CONNECT negotiation.
    urls = [f"{origin_url}/hello?m6={index}" for index in range(count)]
    command = ["curl", "-fSs", "--noproxy", "", "--proxy", proxy, "--cacert", ca,
               "--http1.1", "--parallel", "--parallel-immediate", "--parallel-max", "8",
               "--connect-timeout", "5", "--max-time", "10", "-H", "Connection: close",
               "--write-out", "%{response_code} %{http_version} %{size_download} %{time_total}\n"]
    for url in urls:
        command.extend(["-o", os.devnull, url])
    started = time.monotonic()
    lines = subprocess.check_output(command, env=engine.env, text=True, timeout=60).splitlines()
    elapsed = time.monotonic() - started
    require(len(lines) == count, lines)
    times = []
    for line in lines:
        status, version, size, duration = line.split()
        require((status, version, int(size)) == ("200", "1.1", len(b"hello from the testbed\n")), line)
        times.append(1000 * float(duration))
    return count / elapsed, statistics.median(times)


def tunnels(root, args):
    count = 16 if args.smoke else 256
    with testbed(root, args.testbed) as (_, tls, ca):
        for trial in range(args.trials):
            for use_socks in (bool(trial % 2), not bool(trial % 2)):
                with project(root, args.native, ca, config='ignore-hosts = ["127.0.0.1"]\n') as engine:
                    proxy = engine.proxy.replace("http://", "socks5h://") if use_socks else engine.proxy
                    curl_tunnels(engine, tls, ca, proxy, 8)
                    rate, latency = curl_tunnels(engine, tls, ca, proxy, count)
                    report(case="socks5" if use_socks else "connect", trial=trial + 1,
                           requests=count, connections=8, requests_per_second=rate,
                           median_transfer_ms=latency)


def backend(root, args):
    count = 64 if args.smoke else 2000
    host = "localhost"
    cases = [("native-build", args.native, "native"),
             ("feature-native", args.feature, "native"),
             ("feature-impersonate", args.feature, "impersonate")]
    with testbed(root, args.testbed) as (_, tls, ca):
        url = f"https://{host}:{urlsplit(tls).port}/hello"
        for trial in range(args.trials):
            for label, binary, selected in cases[trial % len(cases):] + cases[:trial % len(cases)]:
                # The impersonation transport requires a DNS name for SNI.
                # Teapot resolves this testbed certificate name from its pin.
                config = f'[hosts]\n"{host}" = "{HOST}"\n[upstream.backend]\n"{host}" = "{selected}"\n'
                with project(root, binary, ca, config=config, scope=host) as engine:
                    idle_rss = engine.rss("VmRSS")
                    oha(engine, url, 32, 1, "1.1")
                    _, _, elapsed = oha(engine, url, count, 1, "1.1")
                    peak_rss = engine.rss("VmHWM")
                    flow = engine.flow("/hello")
                    representation = flow.get("response_representation")
                    expected = "parsed_rebuilt" if selected == "impersonate" else "physical_upstream"
                    require(representation == expected, flow)
                    report(case=label, trial=trial + 1, requests=count, connections=1,
                           representation=representation, requests_per_second=count / elapsed,
                           idle_rss_kib=idle_rss, peak_rss_kib=peak_rss)

                    if selected == "impersonate":
                        status, errors, _ = oha(engine, url, 32, 8, "1.1", require_all=False)
                        require(set(status) <= {"200", "403"} and not errors, (status, errors))
                        require(sum(status.values()) == 32, status)
                        if "403" in status:
                            refused = engine.flow("/hello", state="error")
                            require("the impersonate backend is busy" in refused.get("error", ""), refused)
                        report(case="feature-impersonate-overload", trial=trial + 1, requests=32,
                               connections=8, status_counts=status)


def main():
    families = {"http2": http2, "websocket": websocket, "tunnels": tunnels, "backend": backend}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", choices=families)
    parser.add_argument("--native", type=Path, default=Path("target/m6-perf/bin/teapot-native"))
    parser.add_argument("--testbed", type=Path, default=Path("target/release/teapot-testbed"))
    parser.add_argument("--feature", type=Path, default=Path("target/m6-perf/bin/teapot-feature"))
    parser.add_argument("--scratch", type=Path, default=Path("target/m6-perf"))
    parser.add_argument("--smoke", action="store_true", help="use smaller counts and one trial")
    args = parser.parse_args()
    args.trials = 1 if args.smoke else 3
    args.native, args.feature, args.testbed = (path.resolve() for path in (args.native, args.feature, args.testbed))
    args.scratch = args.scratch.resolve()
    args.scratch.mkdir(parents=True, exist_ok=True)
    report(family=args.family, trials=args.trials, load_average=os.getloadavg(),
           cpu_pressure=Path("/proc/pressure/cpu").read_text().strip())

    def interrupted(number, _frame):
        raise InterruptedError(f"benchmark interrupted by {signal.Signals(number).name}")

    signal.signal(signal.SIGALRM, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    signal.alarm(FAMILY_TIMEOUT)
    try:
        with tempfile.TemporaryDirectory(dir=args.scratch, prefix="tp6-") as scratch:
            families[args.family](Path(scratch), args)
    finally:
        signal.alarm(0)
    report(family=args.family, status="complete", load_average=os.getloadavg(),
           cpu_pressure=Path("/proc/pressure/cpu").read_text().strip())


if __name__ == "__main__":
    main()
