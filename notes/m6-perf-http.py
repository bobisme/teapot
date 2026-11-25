"""Measure the release proxy with private project, CA, and loopback origins on Linux."""
import argparse
import base64
import gzip
import http.server
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import threading
import time

BIN = Path("target/release").resolve()


def measure(root, runtime):
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "XDG_RUNTIME_DIR": str(runtime)}
    project = root / "project"
    project.mkdir()
    testbed = subprocess.Popen(
        [BIN / "teapot-testbed", "--ca-out", root / "origin.pem"],
        env=env, stdout=subprocess.PIPE, text=True,
    )

    def cli(*args):
        out = subprocess.check_output(
            [BIN / "teapot", "--project", project, *args, "--json"], env=env, timeout=30
        )
        return json.loads(out.splitlines()[-1])

    try:
        urls = dict(testbed.stdout.readline().split() for _ in range(2))
        env["SSL_CERT_FILE"] = str(root / "origin.pem")
        engine = cli("proxy", "start", "--no-enforce", "--detach", "--listen", "127.0.0.1:0")["proxy"]["engine"]
        try:
            proxy = "http://" + engine["listener"]
            ca = next(root.rglob("teapot-ca.pem"))
            cpu_file = Path("/proc", str(engine["pid"]), "stat")

            def cpu():
                stat = cpu_file.read_text().split()
                return (int(stat[13]) + int(stat[14])) / os.sysconf("SC_CLK_TCK")

            for burst in (False, True):
                start = time.monotonic()
                cpu_start = cpu()
                for _ in range(10):
                    if burst:
                        cli("proxy", "status")
                        subprocess.run(["curl", "-fsS", "--noproxy", "", "-x", proxy,
                                        urls["plain"] + "/hello"], env=env,
                                       stdout=subprocess.DEVNULL, check=True, timeout=5)
                    time.sleep(0.5)
                print("status + GET" if burst else "idle", "CPU % of one core",
                      round(100 * (cpu() - cpu_start) / (time.monotonic() - start), 2), flush=True)

            for scheme, url in urls.items():
                for reuse in (True, False):
                    args = ["oha", "-n", "500", "-c", "8", "-t", "10s", "--output-format", "json",
                            "-x", proxy, "--cacert", ca, url + "/hello"]
                    if not reuse:
                        args.insert(1, "--disable-keepalive")
                    result = json.loads(subprocess.check_output(args, env=env, timeout=90))
                    assert result["statusCodeDistribution"] == {"200": 500}, result
                    print(scheme, "keep-alive" if reuse else "new connection",
                          round(result["summary"]["requestsPerSec"], 1), "req/s", flush=True)

            # Reproducible random bytes stay well below the decompression ratio limit.
            body = random.Random(6).randbytes(20_000_000)
            coded = gzip.compress(body, compresslevel=1, mtime=0)

            class Blob(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(coded)))
                    self.end_headers()
                    self.wfile.write(coded)

            with http.server.HTTPServer(("127.0.0.1", 0), Blob) as origin:
                threading.Thread(target=origin.handle_request, daemon=True).start()
                subprocess.run(["curl", "-fsS", "--noproxy", "", "-x", proxy, "-o", os.devnull,
                                f"http://127.0.0.1:{origin.server_port}/sample.gz"], env=env,
                               check=True, timeout=30)
            flows = cli("flows", "list", "path:/sample.gz")["flows"]
            assert len(flows) == 1, flows
            for offset in (0, 10_000_000, 19_995_904):
                times = []
                for _ in range(5):
                    start = time.monotonic()
                    flow = cli("flows", "show", str(flows[0]["id"]), "--part", "response", "--base64",
                               "--offset", str(offset), "--max-body", "4096")["flow"]
                    times.append(1000 * (time.monotonic() - start))
                    assert base64.b64decode(flow["response_body_base64"]) == body[offset:offset + 4096]
                print("offset", offset, "median ms", round(statistics.median(times), 2), flush=True)
        finally:
            cli("proxy", "stop")
    finally:
        testbed.terminate()
        testbed.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, default=Path("/tmp"))
    args = parser.parse_args()
    print("load averages", os.getloadavg(), flush=True)
    with (tempfile.TemporaryDirectory(dir=args.scratch.resolve(), prefix="tp-perf-") as scratch,
          tempfile.TemporaryDirectory(dir="/tmp", prefix="tp-perf-") as runtime):
        measure(Path(scratch), Path(runtime))
