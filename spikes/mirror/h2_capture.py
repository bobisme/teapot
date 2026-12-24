#!/usr/bin/env python3
"""What a real browser sends first over HTTP/2, on loopback.

  unshare -Urn python3 h2_capture.py /path/to/first_frames /path/to/chrome-or-firefox

In a network namespace without a route, as notes/browser-hellos/capture.py.
"""
import os
import subprocess
import sys
import tempfile
import threading
import types


def capture_functions():
    """capture.py is a program: without arguments it only defines and exits."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "../../notes/browser-hellos/capture.py")
    names, arguments = {"__name__": "capture"}, sys.argv
    sys.argv = [path]
    try:
        with open(path) as source:
            exec(compile(source.read(), path, "exec"), names)
    except SystemExit:
        pass
    sys.argv = arguments
    return types.SimpleNamespace(**names)


def main():
    capture = capture_functions()
    server_program, binary = map(os.path.abspath, sys.argv[1:3])
    capture.isolated()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
        pem = os.path.join(home, "server.pem")
        parts = [os.path.join(home, name) for name in ("key.pem", "cert.pem")]
        root = [os.path.join(home, name) for name in ("root-key.pem", "root.pem")]
        for (key, cert), extra in (
            (root, ["-subj", "/CN=test root"]),
            (parts, ["-subj", "/CN=" + capture.NAME, "-CA", root[1], "-CAkey", root[0],
                     "-addext", "basicConstraints=critical,CA:FALSE",
                     "-addext", "subjectAltName=DNS:" + capture.NAME]),
        ):
            subprocess.run(
                ["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt",
                 "ec_paramgen_curve:P-256", "-days", "30", "-keyout", key, "-out", cert, *extra],
                check=True, capture_output=True)
        with open(pem, "w") as out:
            for part in parts:
                out.write(open(part).read())
        profile = os.path.join(home, "profile")
        os.mkdir(profile)
        flags = ["--ignore-certificate-errors"]
        if "firefox" in os.path.basename(binary):
            flags = []
            database = "sql:" + profile
            subprocess.run(["certutil", "-N", "-d", database, "--empty-password"], check=True)
            subprocess.run(["certutil", "-A", "-d", database, "-n", "test", "-t", "CP,,", "-i",
                            root[1]], check=True)
        server = subprocess.Popen([server_program, "serve", "4443", pem],
                                  stdout=subprocess.PIPE, text=True)
        assert server.stdout.readline() == "ready\n"
        lines, enough = [], []

        def read():
            for line in server.stdout:
                lines.append(line)
                if sum(x.startswith("HEADERS") for x in lines) == 5 and not enough:
                    enough.append(line)

        threading.Thread(target=read, daemon=True).start()
        capture.browser(binary, flags, f"https://{capture.NAME}:4443/", enough, profile)
        server.kill()
        sys.stdout.write("".join(lines))


main()
