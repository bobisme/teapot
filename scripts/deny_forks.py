#!/usr/bin/env python3
"""Advisories for the crates teapot takes from a fork: part of `just deny`.

cargo-deny reports an advisory, or a yanked release, only for a crate from
crates.io. A fork has the faults of the release it was made from, so this checks
that release instead: the forked crates of Cargo.lock as they are on crates.io,
with teapot's own versions of what they need (bn-143a1).

  deny_forks.py [--offline] [--config FILE]     (default: teapot's deny.toml)
"""
import argparse
import os
import subprocess
import sys
import tempfile
import tomllib

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def packages(lock):
    with open(lock, "rb") as file:
        return tomllib.load(file)["package"]


def forks_of(lock, manifest):
    """[(name, version)] of the crates from git, which Cargo.toml must all name, once."""
    forks = sorted((package["name"], package["version"]) for package in packages(lock)
                   if package.get("source", "").startswith("git+"))
    with open(manifest, "rb") as file:
        patched = sorted(tomllib.load(file)["patch"]["crates-io"])
    if [name for name, _ in forks] != patched:
        sys.exit(f"deny_forks: Cargo.toml patches {patched}, Cargo.lock has {forks} from git")
    return forks


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--config", default=os.path.join(REPO, "deny.toml"))
    args = parser.parse_args()
    offline = ["--offline"] if args.offline else []

    forks = forks_of(os.path.join(REPO, "Cargo.lock"), os.path.join(REPO, "Cargo.toml"))

    with tempfile.TemporaryDirectory(prefix="teapot-deny-forks-") as work:
        manifest, lock = os.path.join(work, "Cargo.toml"), os.path.join(work, "Cargo.lock")
        os.mkdir(os.path.join(work, "src"))
        with open(os.path.join(work, "src/lib.rs"), "w"):
            pass
        with open(manifest, "w") as file:
            file.write('[package]\nname = "forks"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n'
                       'license = "MIT"\n[workspace]\n[dependencies]\n')
            file.writelines(f'{name} = "={version}"\n' for name, version in forks)
        with open(os.path.join(REPO, "Cargo.lock")) as ours, open(lock, "w") as file:
            file.write(ours.read())
        if subprocess.run(["cargo", "metadata", "--format-version", "1", *offline, "--manifest-path", manifest],
                          stdout=subprocess.DEVNULL).returncode:
            sys.exit("deny_forks: cargo cannot resolve the releases the forks were made from")
        checked = {(package["name"], package["version"]) for package in packages(lock)
                   if package.get("source") == CRATES_IO}
        if missing := set(forks) - checked:
            sys.exit(f"deny_forks: not from crates.io: {sorted(missing)}")
        code = subprocess.run(["cargo", "deny", "--manifest-path", manifest, "--config", os.path.abspath(args.config),
                               "--locked", *offline, "check", "--allow", "advisory-not-detected",
                               "advisories"]).returncode
    if code:
        sys.exit("deny_forks: see above; a fix belongs in the fork")
    print("deny_forks: no advisory for the releases of", ", ".join(" ".join(fork) for fork in forks))


if __name__ == "__main__":
    main()
