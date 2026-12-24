#!/usr/bin/env python3
"""Does rustls.patch apply to other rustls 0.23 releases in cargo's registry?

  python3 follow.py

Makes target/follow/VERSION with the patch applied as far as it goes; the parts
that fail are in *.rej files there.
"""
import glob
import os
import shutil
import subprocess

here = os.path.dirname(os.path.abspath(__file__))
follow = os.path.join(here, "target", "follow")
releases = glob.glob(os.path.expanduser("~/.cargo/registry/src/index.crates.io-*/rustls-0.23.*"))
with open(os.path.join(here, "rustls.patch"), "rb") as patch_file:
    patch = patch_file.read()
print(patch.count(b"\n@@ "), "hunks")
for release in sorted(releases, key=lambda path: int(path.rsplit(".", 1)[1])):
    copy = os.path.join(follow, os.path.basename(release))
    if os.path.exists(copy):
        shutil.rmtree(copy)
    shutil.copytree(release, copy)
    done = subprocess.run(["patch", "-p1", "--no-backup-if-mismatch"], cwd=copy, input=patch,
                          capture_output=True)
    lines = done.stdout.decode().splitlines()
    name, failed = "", []
    for line in lines:
        if line.startswith("patching file "):
            name = line.removeprefix("patching file ")
        elif "FAILED at" in line:
            failed.append(f"{name}: {line}")
    moved = sum("offset" in line and "succeeded" in line for line in lines)
    fuzzy = sum("fuzz" in line and "succeeded" in line for line in lines)
    print(f"{os.path.basename(copy)}: {len(failed)} fail, {moved} moved, {fuzzy} with fuzz")
    for line in failed:
        print("   ", line)
