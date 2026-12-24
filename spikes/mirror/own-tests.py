#!/usr/bin/env python3
"""rustls's own unit tests, without and with rustls.patch.

  python3 own-tests.py

The published crate comes without its test data: empty files stand in for it, and
the tests that need it fail with and without the patch. The benches are left out,
and x509-parser is a later version, as cargo has no copy of what they need here.
"""
import glob
import os
import re
import shutil
import subprocess

here = os.path.dirname(os.path.abspath(__file__))
source = glob.glob(os.path.expanduser("~/.cargo/registry/src/index.crates.io-*/rustls-0.23.49"))[0]
for name in ("plain", "patched"):
    copy = os.path.join(here, "target", "own-tests", name)
    if os.path.exists(copy):
        shutil.rmtree(copy)
    shutil.copytree(source, copy)
    if name == "patched":
        with open(os.path.join(here, "rustls.patch"), "rb") as patch:
            subprocess.run(["patch", "-p1", "-s"], cwd=copy, stdin=patch, check=True)
    manifest = os.path.join(copy, "Cargo.toml")
    with open(manifest) as file:
        text = file.read()
    text = re.sub(r"\[\[(bench|example|test)\]\]\n(?:[^\[\n].*\n|\n)*", "", text)
    text = re.sub(r"\[dev-dependencies\.bencher\]\nversion = .*\n", "", text)
    text = text.replace('[dev-dependencies.x509-parser]\nversion = "0.17"',
                        '[dev-dependencies.x509-parser]\nversion = "0.18"')
    text = re.sub(r'    "(aws-lc-rs\?/fips|webpki/aws-lc-rs-fips)",\n', "", text)
    with open(manifest, "w") as file:
        file.write(text + "\n[workspace]\n")
    os.remove(os.path.join(copy, "Cargo.lock"))
    for path in glob.glob(copy + "/src/**/*.rs", recursive=True):
        with open(path) as file:
            wanted = re.findall(r'include_(?:bytes|str)!\(\s*"([^"]+)"', file.read())
        for data in wanted:
            data = os.path.normpath(os.path.join(os.path.dirname(path), data))
            if not os.path.exists(data):
                os.makedirs(os.path.dirname(data), exist_ok=True)
                open(data, "w").close()
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(here, "target", "own-tests", "build"),
               CARGO_BUILD_JOBS="16")
    done = subprocess.run(
        ["nice", "cargo", "test", "--offline", "--lib", "--no-default-features", "--features",
         "std,tls12,aws_lc_rs,brotli,zlib,logging"],
        cwd=copy, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with open(copy + ".log", "w") as log:
        log.write(done.stdout)
    results = dict(re.findall(r"^test (\S+) .*\.\.\. (ok|FAILED)$", done.stdout, re.M))
    failed = {test for test, result in results.items() if result == "FAILED"}
    print(f"{name}: {len(results) - len(failed)} pass, {len(failed)} fail")
    print(*re.findall(r"^error.*\n.*", done.stdout, re.M)[:10], sep="\n")
    if name == "plain":
        before = results
differ = sorted(test for test in before.keys() | results.keys()
                if before.get(test) != results.get(test))
print(len(differ), "results differ", *differ[:20], sep="\n    ")
