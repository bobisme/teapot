#!/usr/bin/env python3
"""Compares ClientHellos recorded by capture.py.

  compare.py FILE ...              list the labels and what each one sends
  compare.py FILE ... -- A B       show where label A differs from label B

Values that change from one hello to the next (GREASE, the order Chrome
shuffles, key shares, the ECH size) are reduced to what stays: a list of
extensions is shown sorted, and a size as the set of sizes seen.
"""
import sys

NAMES = {
    0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
    13: "signature_algorithms", 16: "alpn", 18: "sct", 21: "padding",
    23: "extended_master_secret", 27: "compress_certificate", 28: "record_size_limit",
    34: "delegated_credential", 35: "session_ticket", 41: "pre_shared_key",
    43: "supported_versions", 45: "psk_key_exchange_modes", 51: "key_share",
    17513: "alps_old", 17613: "alps", 51764: "trust_anchors",
    65037: "encrypted_client_hello", 65281: "renegotiation_info",
}


def number(data, at):
    return int.from_bytes(data[at : at + 2], "big")


def grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def show(value):
    return "GREASE" if grease(value) else f"{value:04x}"


def numbers(data):
    return " ".join(show(number(data, at)) for at in range(0, len(data) - 1, 2))


def strings(data):
    out, at = [], 2
    while at < len(data):
        out.append(data[at + 1 : at + 1 + data[at]].decode())
        at += 1 + data[at]
    return ",".join(out)


def shares(data):
    out, at = [], 2
    while at < len(data):
        out.append(f"{show(number(data, at))}:{number(data, at + 2)}")
        at += 4 + number(data, at + 2)
    return " ".join(out)


def facts(hello):
    """What one hello says, by name. `sizes` are kept apart: they vary."""
    body = hello[9:]
    at = 34
    at += 1 + body[at]
    size = number(body, at)
    suites = numbers(body[at + 2 : at + 2 + size])
    at += 2 + size
    at += 1 + body[at]
    at += 2
    found = []
    while at < len(body):
        size = number(body, at + 2)
        found.append((number(body, at), body[at + 4 : at + 4 + size]))
        at += 4 + size
    of = dict(found)
    kinds = sorted(NAMES.get(k, str(k)) for k in of if not grease(k) and k != 21)
    out = {
        "cipher suites": suites,
        "extensions": " ".join(kinds),
        "alpn": strings(of.get(16, b"")),
        "alps": strings(of.get(17513) or of.get(17613) or b""),
        "groups": numbers(of.get(10, b"")[2:]),
        "key shares": shares(of.get(51, b"")),
        "signature algorithms": numbers(of.get(13, b"")[2:]),
        "versions": numbers(of.get(43, b"")[1:]),
        "certificate compression": of.get(27, b"").hex(),
        "delegated credentials": of.get(34, b"").hex(),
        "record size limit": of.get(28, b"").hex(),
        "trust anchors": of.get(51764, b"").hex(),
    }
    return out, len(of.get(65037, b""))


def read(paths):
    labels = {}
    for path in paths:
        for line in open(path):
            if line.startswith("#") or "|" not in line:
                continue
            *label, kind, hexed = [part.strip() for part in line.split("|")]
            key = " | ".join(label) + " | " + kind
            values, ech = facts(bytes.fromhex(hexed))
            merged = labels.setdefault(key, {})
            for name, value in values.items():
                merged.setdefault(name, set()).add(value)
            merged.setdefault("ECH sizes seen", set()).add(str(ech))
    return labels


def text(values):
    return " / ".join(sorted(values)) or "-"


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    split = args.index("--") if "--" in args else len(args)
    labels = read(args[:split])
    if split == len(args):
        for label, values in labels.items():
            print(label)
            for name, value in values.items():
                print(f"  {name}: {text(value)}")
        return
    a, b = args[split + 1 :]
    missing = [label for label in (a, b) if label not in labels]
    if missing:
        sys.exit(f"no such label: {missing}; there are:\n  " + "\n  ".join(labels))
    same = True
    for name in labels[a]:
        left, right = labels[a][name], labels[b][name]
        if left != right:
            # Random within a few sizes in Chrome: look at more samples first.
            same = same and name == "ECH sizes seen"
            print(f"{name}\n  {a}: {text(left)}\n  {b}: {text(right)}")
    if same:
        print("no difference that stays")


main()
