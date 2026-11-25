"""Run an installed release archive against a one-request loopback fixture."""

import argparse
from contextlib import closing
import http.client
import http.server
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import threading


HOST = "127.0.0.1"
REQUEST_PATH = "/release-smoke"
BODY = b"teapot release smoke\n"
TIMEOUT = 30


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != REQUEST_PATH:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)


def install_binary(archive, binary, version, target):
    name = f"teapot-{version}-{target}/teapot"
    with tarfile.open(archive, "r:gz") as package:
        members = [member for member in package.getmembers() if member.name == name]
        if len(members) != 1 or not members[0].isfile() or not members[0].mode & 0o111:
            raise ValueError(f"expected an executable regular file {name} in {archive}")
        with package.extractfile(members[0]) as source, binary.open("xb") as dest:
            shutil.copyfileobj(source, dest)
    binary.chmod(0o755)


def capture(teapot):
    try:
        started = teapot("proxy", "start", "--detach", "--listen", f"{HOST}:0", "--no-enforce")
        proxy_host, proxy_port = started["proxy"]["engine"]["listener"].rsplit(":", 1)
        if proxy_host != HOST:
            raise RuntimeError(f"the proxy did not bind to {HOST}: {started}")

        with http.server.HTTPServer((HOST, 0), Origin) as origin:
            origin.timeout = TIMEOUT
            port = origin.server_port
            server = threading.Thread(target=origin.handle_request, daemon=True)
            server.start()
            with closing(http.client.HTTPConnection(HOST, int(proxy_port), timeout=TIMEOUT)) as client:
                client.request("GET", f"http://{HOST}:{port}{REQUEST_PATH}",
                               headers={"Connection": "close"})
                response = client.getresponse()
                if response.status != 200 or response.read() != BODY:
                    raise RuntimeError(f"proxy did not return the origin response (HTTP {response.status})")
            server.join(timeout=TIMEOUT)

        flows = teapot("flows", "list")["flows"]
        expected = {"host": HOST, "port": port, "path": REQUEST_PATH,
                    "method": "GET", "status": 200, "origin": "proxy"}
        if not any(all(flow.get(key) == value for key, value in expected.items()) for flow in flows):
            raise RuntimeError(f"request missing from the capture: {flows}")
    finally:
        teapot("proxy", "stop")


def smoke(archive, version, target, commit):
    with tempfile.TemporaryDirectory(prefix="tp-release-") as temporary:
        work = Path(temporary)
        bin_dir = work / "bin"
        home = work / "home"
        project = work / "project"
        for directory in (bin_dir, home, project):
            directory.mkdir(mode=0o700)
        install_binary(archive, bin_dir / "teapot", version, target)

        # Keep project state and discovery of optional tools isolated from the host.
        environment = {"HOME": str(home), "PATH": str(bin_dir), "TMPDIR": str(work)}

        def teapot(*args):
            command = ["teapot", *args, "--json"]
            result = subprocess.run(command, cwd=project, env=environment, text=True,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=TIMEOUT)
            if result.returncode:
                raise RuntimeError(f"{' '.join(command)} exited {result.returncode}\n{result.stdout}")
            return json.loads(result.stdout)

        metadata = teapot("version")["version"]
        expected = {"version": version, "target": target, "commit": commit, "profile": "release"}
        if (any(metadata.get(key) != value for key, value in expected.items())
                or metadata["features"]["impersonate"] is not True):
            raise RuntimeError(f"unexpected release metadata: {metadata}")

        teapot("projects", "init")
        checks = {check["id"]: check for check in teapot("doctor")["checks"]}
        if checks.get("reactor", {}).get("status") != "ok" or not all(
            check.get("ok") is True for check in checks.values()
        ):
            raise RuntimeError(f"unexpected doctor checks: {checks}")
        capture(teapot)
        print(f"release-smoke: {target} {version} {commit} passed version, doctor and loopback capture")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    smoke(args.archive, args.version, args.target, args.commit)
