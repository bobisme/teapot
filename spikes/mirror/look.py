#!/usr/bin/env python3
"""Shows what notes/browser-hellos/compare.py leaves out: the order of the
extensions, each GREASE value by place, how key shares relate to each other, and
the inside of the ECH extension.

  look.py FILE ... [-- LABEL-PREFIX]
"""
import sys


def u16(data, at):
    return int.from_bytes(data[at : at + 2], "big")


def grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def u16s(data):
    return [u16(data, at) for at in range(0, len(data) - 1, 2)]


def parse(record):
    body = record[9:]
    out = {
        "record": (record[0], u16(record, 1), u16(record, 3)),
        "handshake length": int.from_bytes(record[6:9], "big"),
        "legacy version": u16(body, 0),
        "random": body[2:34],
    }
    at = 34
    out["session id"] = body[at + 1 : at + 1 + body[at]]
    at += 1 + body[at]
    size = u16(body, at)
    out["suites"] = u16s(body[at + 2 : at + 2 + size])
    at += 2 + size
    out["compression"] = body[at + 1 : at + 1 + body[at]]
    at += 1 + body[at]
    assert u16(body, at) == len(body) - at - 2
    at += 2
    out["extensions"] = []
    while at < len(body):
        size = u16(body, at + 2)
        out["extensions"].append((u16(body, at), body[at + 4 : at + 4 + size]))
        at += 4 + size
    return out


def shares(data):
    out, at = [], 2
    while at < len(data):
        size = u16(data, at + 2)
        out.append((u16(data, at), data[at + 4 : at + 4 + size]))
        at += 4 + size
    return out


def ech(data):
    if not data:
        return "-"
    enc = u16(data, 6)
    payload = u16(data, 8 + enc)
    return (
        f"type {data[0]} kdf {u16(data, 1)} aead {u16(data, 3)} config {data[5]:02x} "
        f"enc {enc} (top bit {data[8 + enc - 1] >> 7}) payload {payload}"
    )


def main():
    args = sys.argv[1:]
    split = args.index("--") if "--" in args else len(args)
    wanted = args[split + 1] if split < len(args) else ""
    for path in args[:split]:
        for line in open(path):
            if line.startswith("#") or "|" not in line or not line.startswith(wanted):
                continue
            *label, hexed = [part.strip() for part in line.split("|")]
            hello = parse(bytes.fromhex(hexed))
            of = dict(hello["extensions"])
            greased = {
                "suite": [f"{v:04x}" for v in hello["suites"] if grease(v)],
                "extension": [
                    f"{k:04x}={v.hex() or 'empty'}@{n}"
                    for n, (k, v) in enumerate(hello["extensions"])
                    if grease(k)
                ],
                "group": [f"{v:04x}" for v in u16s(of.get(10, b"")[2:]) if grease(v)],
                "share": [f"{k:04x}={v.hex()}" for k, v in shares(of[51]) if grease(k)],
                "sigalg": [f"{v:04x}" for v in u16s(of.get(13, b"")[2:]) if grease(v)],
                "version": [f"{v:04x}" for v in u16s(of.get(43, b"")[1:]) if grease(v)],
            }
            key = dict(shares(of[51]))
            print(" | ".join(label), "record", hello["record"])
            print("  sizes: session id", len(hello["session id"]), "compression",
                  hello["compression"].hex(), "extensions", len(hello["extensions"]))
            print("  order:", " ".join(
                "G" if grease(k) else str(k) for k, _ in hello["extensions"]))
            print("  grease:", " ".join(f"{k}:{','.join(v)}" for k, v in greased.items() if v))
            print("  X25519 share is the one inside X25519MLKEM768:",
                  key.get(0x11EC, b"")[-32:] == key.get(0x1D))
            print("  ech:", ech(of.get(65037)))
            known = {0, 10, 13, 16, 43, 51, 65037, 51764}
            print("  bodies:", " ".join(
                f"{k}={v.hex() or 'empty'}" for k, v in sorted(hello["extensions"])
                if k not in known and not grease(k)))


if __name__ == "__main__":
    main()
