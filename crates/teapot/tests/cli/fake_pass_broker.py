"""The read-only broker fixture used by the launcher and ownership tests."""

from hashlib import sha256
from pathlib import Path
import json
import socket
import sys
import tomllib

REVISION = "7c06ea837ab6aa98858dc18e4be1fbaf6f3e85ff"
CAPABILITIES = [
    "hello", "pass", "watch", "block-spend", "referenced-spend", "spend-batch",
    "receipt", "verified-ledger",
]


def reply(command, pass_file):
    op = command["op"]
    fields = {"op": op, "result": "ok", "file": str(pass_file)}
    if op == "hello":
        return fields | {
            "protocol": "pass-broker-v1",
            "hallpass_revision": REVISION,
            "capabilities": CAPABILITIES,
        }
    if op == "pass":
        data = pass_file.read_bytes()
        text = data.decode()
        return fields | {
            "text": text,
            "digest": "sha256:" + sha256(data).hexdigest(),
            "pass_id": tomllib.loads(text)["id"],
            "stopping": False,
            "withdrawn": None,
        }
    return fields | {
        "result": "error",
        "error": {"message": "read-only test fixture", "recording": "not-recorded"},
    }


socket_file = Path(sys.argv[1])
pass_file = Path(sys.argv[2]).absolute()
with socket.socket(socket.AF_UNIX) as server:
    server.bind(str(socket_file))
    server.listen()
    while True:
        stream, _ = server.accept()
        with stream, stream.makefile("rwb") as request:
            line = request.readline()
            if line:
                request.write(json.dumps(reply(json.loads(line), pass_file)).encode() + b"\n")
