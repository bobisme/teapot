"""Check the licenses and notices in a Teapot release archive."""

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib

sys.dont_write_bytecode = True  # no scripts/__pycache__ in the tree
import rustls_fork


REPO = Path(__file__).resolve().parents[1]
RELEASE = ["--manifest-path", "crates/teapot/Cargo.toml", "--locked", "--features", "impersonate"]
RIDER = "LicenseRef-MIT-OpenAI-Anthropic-Rider"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
ASUPERSYNC = "https://github.com/Dicklesworthstone/asupersync"
FRANKENTUI = "https://github.com/Dicklesworthstone/frankentui"
ASUPERSYNC_SUPPORT = {"asupersync-macros", "franken-decision", "franken-evidence", "franken-kernel"}
# The three repository revisions below have the same root LICENSE. Packages
# that omit that file must still resolve to the version and revision we checked.
ASUPERSYNC_RELEASE = (ASUPERSYNC, "0.6.2", "a5d23e8dd2c8d776bd02e2da8e38e6296600e84c")
ASUPERSYNC_SUPPORT_RELEASE = (ASUPERSYNC, "0.6.0", "f9e5c17e45939818eeb025f7c6ab440ca7f7174e")
FRANKENTUI_RELEASE = (FRANKENTUI, "0.7.0", "798efa0bb746601cea78b75ad8bc859f738a6456")
# bn-f2qn: ftui-core comes from the owner's fork, tag v0.7.0 plus the one-function
# probe fix, pinned by rev in the root Cargo.toml. A git checkout has no
# .cargo_vcs_info.json, so the source string carries the revision.
FRANKENTUI_FORK_CORE = ("git+https://github.com/bobisme/frankentui"
                        "?rev=cd10b2a2983f3e6567b89c182257904a8710f2db#cd10b2a2983f3e6567b89c182257904a8710f2db")
RIDER_LICENSE_SHA256 = "32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509"
DOCUMENTS = {"LICENSE-MIT", "LICENSE-APACHE", "README.md", "THIRD-PARTY-NOTICES"}
RULE = b"-" * 80 + b"\n"
SECTION = re.compile(rb"(?m)^={80}\nSECTION ([0-9]+): [^\n]+\n={80}\n")
ORDINARY_LICENSE = re.compile(rb"(?m)^-{80}\n([^\n]+)\n\nUsed by:\n((?:  [^\n]+\n)+)\n")
NOTICE_ENTRY = re.compile(rb"  ([\w-]+) ([0-9]\S*)(?: \([^\n]*\))?")
TREE_ENTRY = re.compile(r"([\w-]+) v([0-9]\S*)(?: .*|)$")


class CheckError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckError(message)


def cargo_output(*args):
    return subprocess.check_output(["cargo", *args], cwd=REPO)


def host_target():
    version = subprocess.check_output(["rustc", "-vV"], cwd=REPO, text=True)
    for line in version.splitlines():
        if line.startswith("host: "):
            return line.removeprefix("host: ")
    raise CheckError("rustc did not report a host target")


def release_crates(target):
    metadata = json.loads(cargo_output("metadata", "--format-version", "1", *RELEASE,
                                       "--filter-platform", target))
    members = set(metadata["workspace_members"])
    packages = defaultdict(list)
    for crate in metadata["packages"]:
        if crate["id"] in members:
            require(crate["license"] == "MIT OR Apache-2.0",
                    f"{crate['manifest_path']} must declare MIT OR Apache-2.0")
        packages[crate["name"], crate["version"]].append(crate)

    # Metadata unifies workspace and dev features. Cargo tree with these edge
    # kinds gives the packages actually selected for the release binary.
    tree = cargo_output("tree", *RELEASE, "-p", "teapot", "--target", target, "--color", "never",
                        "--edges", "normal,build", "--prefix", "none", "--format", "{p}")
    selected = {}
    for line in tree.decode().splitlines():
        match = TREE_ENTRY.fullmatch(line)
        require(match, f"could not read a package from cargo tree: {line!r}")
        key = match.groups()
        candidates = packages[key]
        require(len(candidates) == 1, f"Cargo metadata does not uniquely identify {display(key)}")
        crate, = candidates
        if crate["id"] not in members:
            selected[key] = crate
    return selected


def display(crate):
    return " ".join(crate)


def require_same(actual, expected, label, format_item=str):
    differences = []
    for prefix, items in [("missing", expected - actual), ("unexpected", actual - expected)]:
        if items:
            differences.append(f"{prefix} {', '.join(map(format_item, sorted(items)))}")
    require(not differences, f"{label}: {', '.join(differences)}")


def entries(rows):
    packages = []
    for line in rows.splitlines():
        match = NOTICE_ENTRY.fullmatch(line)
        require(match, f"malformed crate entry in notices: {line!r}")
        packages.append(tuple(field.decode() for field in match.groups()))
    return packages


def rider_crates(crates):
    return {key for key, crate in crates.items() if RIDER in re.split(r"[\s()]+", crate["license"] or "")}


def check_deny(licenses, rider):
    require(RIDER not in licenses.get("allow", []), "deny.toml allows the rider globally")
    names = [entry["crate"] for entry in licenses.get("exceptions", []) if RIDER in entry["allow"]]
    require(len(names) == len(set(names)), "deny.toml repeats a rider exception")
    require_same(set(names), {name for name, _ in rider}, "deny.toml rider exceptions")


def source_dir(crate):
    return Path(crate["manifest_path"]).parent


def crate_named(crates, name):
    candidates = [crate for crate in crates.values() if crate["name"] == name]
    require(len(candidates) == 1, f"expected one {name} crate in the release graph")
    return candidates[0]


def check_rider_provenance(crate):
    name = crate["name"]
    if name == "asupersync":
        repository, version, revision = ASUPERSYNC_RELEASE
    elif name in ASUPERSYNC_SUPPORT:
        repository, version, revision = ASUPERSYNC_SUPPORT_RELEASE
    elif name == "ftui" or name.startswith("ftui-"):
        repository, version, revision = FRANKENTUI_RELEASE
    else:
        raise CheckError(f"{name} has no reviewed rider provenance")

    directory = source_dir(crate)
    fork = name == "ftui-core" and crate["source"] == FRANKENTUI_FORK_CORE
    require(crate["source"] == CRATES_IO or fork, f"{name} rider source differs from its reviewed source")
    require(crate["repository"] == repository, f"{name} rider repository differs from {repository}")
    require(crate["version"] == version, f"{name} rider version differs from reviewed version {version}")
    if fork:
        return
    vcs = json.loads((directory / ".cargo_vcs_info.json").read_bytes())
    require(vcs["git"]["sha1"] == revision, f"{name} rider revision differs from reviewed revision {revision}")
    require(not vcs["git"].get("dirty", False), f"{name} rider package has a dirty upstream revision")


def check_rider_text(text, crates, rider):
    require(any(name == "ftui" or name.startswith("ftui-") for name, _ in rider),
            "release graph has no Frankentui rider crates")
    for key in sorted(rider):
        check_rider_provenance(crates[key])

    asupersync = crate_named(crates, "asupersync")
    upstream = source_dir(asupersync) / "LICENSE"
    require(text == upstream.read_bytes(), f"rider differs from asupersync {asupersync['version']} LICENSE")
    require(hashlib.sha256(text).hexdigest() == RIDER_LICENSE_SHA256,
            "rider differs from the LICENSE at the reviewed upstream revisions")


def check_notices(notices, crates, rider):
    markers = list(SECTION.finditer(notices))
    require([marker[1] for marker in markers] == [b"1", b"2", b"3", b"4", b"5", b"6", b"7"],
            "expected notice sections 1 through 7 in order")
    rider_section = notices[markers[0].end():markers[1].start()]
    ordinary_section = notices[markers[1].end():markers[2].start()]
    intro = f"\nThese crates declare the licence {RIDER}:\n".encode()
    text_intro = b"\nLicence text, as published by the authors of asupersync and frankentui:\n\n" + RULE
    rows, found, text_body = rider_section.removeprefix(intro).partition(text_intro)
    text, closing, trailer = text_body.partition(RULE)
    require(rider_section.startswith(intro) and found and closing and not trailer.strip(),
            "malformed rider notice section")
    listed_rider = entries(rows)
    require(len(listed_rider) == len(set(listed_rider)), "rider notice lists a crate more than once")
    require_same(set(listed_rider), rider, "rider notice crates", display)

    groups = list(ORDINARY_LICENSE.finditer(ordinary_section))
    ordinary = set()
    hallpass = crate_named(crates, "hallpass")
    hallpass_key = (hallpass["name"], hallpass["version"])
    hallpass_license = (source_dir(hallpass) / "LICENSE-MIT").read_bytes()
    hallpass_licensed = False
    for index, group in enumerate(groups):
        require(RIDER.encode() not in group[1], "rider listed in an ordinary license group")
        listed = set(entries(group[2]))
        ordinary.update(listed)
        if hallpass_key in listed:
            end = groups[index + 1].start() if index + 1 < len(groups) else len(ordinary_section)
            contents = ordinary_section[group.end():end]
            if contents.rstrip(b"\n") == hallpass_license.rstrip(b"\n"):
                hallpass_licensed = True

    require_same(ordinary, set(crates) - rider, "ordinary notice crates", display)
    require(hallpass_licensed, "hallpass notice must reproduce the hallpass package's LICENSE-MIT")
    check_rider_text(text, crates, rider)
    require(notices.count(text) == 1, "the rider license text must appear only in section 1")
    boringssl_license = source_dir(crate_named(crates, "btls-sys")) / "deps/boringssl/LICENSE"
    require(boringssl_license.read_bytes() in notices[markers[4].end():markers[5].start()],
            "BoringSSL notice must reproduce the pinned btls-sys deps/boringssl/LICENSE")
    # bn-39uj: the bundled parameter word list (teapot's own; a teapot-core
    # test keeps the version line equal to the list's header).
    require(b"crates/teapot-core/wordlists/param-names.txt" in notices[markers[5].end():markers[6].start()],
            "section 6 must name the bundled parameter word list")
    # bn-3mmjy: cargo-about cannot fill in AWS-LC's copyright notices.
    aws_lc = notices[markers[6].end():]
    aws_lc_license = source_dir(crate_named(crates, "aws-lc-sys")) / "LICENSE"
    require(aws_lc_license.read_bytes() in aws_lc,
            "AWS-LC notice must reproduce the pinned aws-lc-sys LICENSE")
    aws_lc_rs = (source_dir(crate_named(crates, "aws-lc-rs")) / "LICENSE").read_bytes()
    isc = aws_lc_rs.partition(b"\nISC license\n")[2].partition(b"\n\n")[2].strip(b"\n")
    require(isc.startswith(b"Copyright ") and isc in aws_lc,
            "AWS-LC notice must reproduce the ISC licence of the pinned aws-lc-rs")


def archive_documents(archive):
    docs = {}
    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        roots = {entry.name.split("/", 1)[0] for entry in members}
        require(len(roots) == 1, "archive must have a single top-level directory")
        root, = roots
        require(any(entry.name == root and entry.isdir() for entry in members),
                "archive is missing its top-level directory")
        for name in sorted(DOCUMENTS):
            entries = [entry for entry in members if entry.name == f"{root}/{name}"]
            require(len(entries) == 1 and entries[0].isfile() and entries[0].size > 0,
                    f"archive must contain one nonempty regular {name} file")
            with package.extractfile(entries[0]) as file:
                docs[name] = file.read()
    return docs


def check_rustls(crates):
    # bn-143a1: rustls's release and the commits of ours in notes/rustls-fork.diff.
    rustls = crate_named(crates, "rustls")
    try:
        rustls_fork.check_crate(rustls["source"], rustls["manifest_path"])
    except SystemExit as error:
        raise CheckError(error) from error


def check_archive(archive, target, work):
    docs = archive_documents(archive)
    for name in sorted(DOCUMENTS - {"THIRD-PARTY-NOTICES"}):
        require(docs[name] == (REPO / name).read_bytes(), f"archive {name} differs from the checkout")
    markers = [b"`asupersync`", b"`frankentui`", b"OpenAI/Anthropic Rider",
               b"restricts those parties' use of any binary", b"THIRD-PARTY-NOTICES"]
    paragraphs = [b" ".join(paragraph.split()) for paragraph in docs["README.md"].split(b"\n\n")]
    require(any(all(marker in paragraph for marker in markers) for paragraph in paragraphs),
            "archive README.md is missing the rider statement")

    crates = release_crates(target)
    rider = rider_crates(crates)
    with (REPO / "deny.toml").open("rb") as config:
        check_deny(tomllib.load(config)["licenses"], rider)
    notices = docs["THIRD-PARTY-NOTICES"]
    check_notices(notices, crates, rider)
    check_rustls(crates)

    expected = work / "regenerated-notices"
    subprocess.run(["bash", "scripts/release-notices.sh", expected], cwd=REPO, check=True,
                   env={**os.environ, "TEAPOT_RELEASE_TARGET": target})
    require(notices == expected.read_bytes(), "archive notices differ from freshly generated notices")
    print(f"package-check: {len(crates)} third-party crates, {len(rider)} rider crates ({target})")


def fixture_archive(work, target):
    stage = work / "stage"
    stage.mkdir()
    for name in DOCUMENTS:
        (stage / name).write_bytes((REPO / name).read_bytes())
    (stage / "INSTALL").write_text("Package-check fixture.\n")
    executable = stage / "teapot"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    subprocess.run(["bash", "scripts/package-release.sh", "teapot", "0.0.0", target, stage, work],
                   cwd=REPO, check=True, stdout=subprocess.DEVNULL)
    return work / f"teapot-0.0.0-{target}.tar.gz"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path, help="release archive (default: package a local fixture)")
    parser.add_argument("--target", default=os.environ.get("TEAPOT_RELEASE_TARGET"), help="release target triple")
    args = parser.parse_args()
    try:
        target = args.target or host_target()
        with tempfile.TemporaryDirectory(prefix="teapot-package-check-") as temp:
            work = Path(temp)
            check_archive(args.archive or fixture_archive(work, target), target, work)
    except (CheckError, EOFError, KeyError, OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"package-check: {error}\n")


if __name__ == "__main__":
    main()
