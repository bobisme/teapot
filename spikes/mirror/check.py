#!/usr/bin/env python3
"""Checks what notes/browser-hellos/compare.py leaves out.

  check.py CAPTURED MIRRORED

For every label of CAPTURED, the hellos "LABEL (teapot)" of MIRRORED must have
the same properties; and no random, key or ECH content may be a captured one.
"""
import sys
from collections import defaultdict

from look import grease, parse, shares, u16, u16s

DRAWN = {0, 10, 13, 43, 51, 65037}


def read(path):
    labels = defaultdict(list)
    for line in open(path):
        if line.startswith("#") or "|" not in line:
            continue
        browser, trials, kind, hexed = [part.strip() for part in line.split("|")]
        labels[browser, trials, kind].append(parse(bytes.fromhex(hexed)))
    return labels


def properties(hello):
    """Everything that must be the same in two hellos of one browser."""
    of = dict(hello["extensions"])
    kinds = [kind for kind, _ in hello["extensions"]]
    greased = [(at, body) for at, (kind, body) in enumerate(hello["extensions"]) if grease(kind)]
    key = dict(shares(of[51]))
    group = [v for v in u16s(of[10][2:]) if grease(v)]
    ech = of[65037]
    enc = u16(ech, 6)

    def masked(data, skip):
        return ["G" if grease(v) else v for v in u16s(data[skip:])]

    return {
        "record type and version": hello["record"][:2],
        "record is the whole message": hello["record"][2] == hello["handshake length"] + 4,
        "legacy version": hello["legacy version"],
        "session id size": len(hello["session id"]),
        "compression": hello["compression"],
        "suites": ["G" if grease(v) else v for v in hello["suites"]],
        "extension count": len(kinds),
        "GREASE extensions, place and body": greased,
        "extension set": sorted(k for k in kinds if not grease(k)),
        "bodies": {k: v for k, v in of.items() if k not in DRAWN and not grease(k)},
        "server name": of[0],
        "groups": (of[10][:2], masked(of[10], 2)),
        "signature algorithms": (of[13][:2], masked(of[13], 2)),
        "versions": (of[43][:1], masked(of[43], 1)),
        "key shares": [("G" if grease(k) else k, len(v), v if grease(k) else None)
                       for k, v in shares(of[51])],
        "GREASE group is the GREASE key share": group == [k for k in key if grease(k)],
        "GREASE extensions differ": len(greased) == len({k for k in kinds if grease(k)}),
        "one X25519 key for both shares": key[0x11EC][-32:] == key[0x1D],
        "ECH type, KDF, key size": (ech[0], ech[1:3], enc),
        "ECH length adds up": len(ech) == 10 + enc + u16(ech, 8 + enc),
    }


def secrets(hello):
    of = dict(hello["extensions"])
    ech = of[65037]
    out = {hello["random"], hello["session id"], ech[8:40], ech[42:]}
    out.update(v for k, v in shares(of[51]) if not grease(k))
    return out


def spread(hellos):
    """Values that vary: what is seen, to compare by eye or as sets."""
    of = [dict(h["extensions"]) for h in hellos]
    return {
        "orders": len({tuple(k for k, _ in h["extensions"] if not grease(k)) for h in hellos}),
        "ECH AEADs": sorted({u16(e[65037], 3) for e in of}),
        "ECH payloads": sorted({u16(e[65037], 40) for e in of}),
        "ECH key top bit": sorted({e[65037][39] >> 7 for e in of}),
        "GREASE suites": len({v for h in hellos for v in h["suites"] if grease(v)}),
    }


def main():
    captured, mirrored = read(sys.argv[1]), read(sys.argv[2])
    known = {secret for hellos in captured.values() for h in hellos for secret in secrets(h)}
    failed = False
    fresh = set()
    for (browser, trials, kind), real in captured.items():
        ours = mirrored[browser, trials + " (teapot)", kind]
        wanted = properties(real[0])
        bad = set()
        for hello in real + ours:
            for name, value in properties(hello).items():
                if value != wanted[name]:
                    bad.add(name + (" (between captured ones)" if hello in real else ""))
        for hello in ours:
            if secrets(hello) & (known | fresh):
                bad.add("a value that is not fresh")
            fresh |= secrets(hello)
        orders = [[k for k, _ in h["extensions"]] for h in real + ours]
        if not any(grease(k) for k in orders[0]) and any(o != orders[0] for o in orders):
            bad.add("the fixed order")
        failed |= bool(bad) or not ours
        print(f"{browser} | {trials} | {kind}: {len(real)} captured, {len(ours)} mirrored:",
              ", ".join(sorted(bad)) or "same")
        print("  captured:", spread(real))
        print("  mirrored:", spread(ours))
    sys.exit(failed)


main()
