#!/usr/bin/env python3
"""teapot's fork of rustls (notes/rustls-fork.md). CLONE is a clone of the fork.

  rustls_fork.py move CLONE VERSION
      a branch teapot-VERSION in CLONE: rustls's release, then our commits
  rustls_fork.py test CLONE
      rustls's own tests on the release and on the branch, and what differs
  rustls_fork.py pin CLONE
      points teapot at the branch: Cargo.toml and notes/rustls-fork.diff
  rustls_fork.py check [--published]
      the commit teapot is built with is the release and that diff, nothing else.
      Reads the checkout cargo builds from, so it needs no network after a build or
      `cargo fetch`. Without that checkout or its history it fails.
      --published: also, the release is the crate on crates.io, which it downloads if
      cargo has no copy. `move`, `test` and `pin` always look at that.

  rustls_fork.py suite TREE OUT [--only STEP,...] [--boringssl DIR]
      rustls's own test suite on the checkout TREE, one result a line in OUT
  rustls_fork.py compare BEFORE AFTER
      two such files: every test of BEFORE must have the same result in AFTER

`suite` runs the steps of rustls's CI that need no network, in a namespace with
only loopback. Get the dependencies first: `cargo fetch --locked` in TREE. BoGo is
BoringSSL's protocol test: its runner comes from DIR, a BoringSSL source tree, by
default the one in cargo's copy of btls-sys. That is not the commit rustls tests with
(bogo/runme): it wants other names for some errors, and those tests fail on every
rustls. What rustls answered is written with the result, so `compare` sees it change.
"""
import argparse
import glob
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIFF = os.path.join(REPO, "notes/rustls-fork.diff")
FORK = "https://github.com/bobisme/rustls"
UPSTREAM = "https://github.com/rustls/rustls"
HEAD = """All of the difference between rustls and the fork teapot is built with.
Made by `just rustls-fork pin`, compared with the fork by `just package-check`.

rustls {tag} is {base}
the fork is {fork}

"""
# How a published rustls differs from its commit. Anything else is an error.
WRITTEN_BY_CARGO = (".cargo_vcs_info.json", "Cargo.lock", "Cargo.toml")
MOVED_BY_CARGO = {"Cargo.toml.orig": "rustls/Cargo.toml", "README.md": "README.md"}
LEFT_OUT_BY_CARGO = ("src/testdata/", "tests/")  # `exclude` in its Cargo.toml

TEST = "cargo test --offline --no-fail-fast "
STEPS = {
    # rustls's .github/workflows/build.yml, "Build+test" and "Features"
    "all-features": TEST + "--release --locked --all-features --all-targets",
    "all-features-doc": TEST + "--release --locked --all-features --doc",
    "default": TEST + "--locked",
    "no-default": TEST + "--locked --no-default-features",
    "ring-tls12": TEST + "--locked --no-default-features --features tls12,std",
    "aws-lc-rs": TEST + "--no-default-features --features aws_lc_rs,tls12,read_buf,logging,std --all-targets",
    "aws-lc-rs-tls12": TEST + "--no-default-features --features aws_lc_rs,tls12,std",
    "fips": TEST + "--release --no-default-features --features fips,tls12,read_buf,logging,std --all-targets",
    "provider-example": TEST + "--all-features -p rustls-provider-example",
    "provider-test": TEST + "--all-features -p rustls-provider-test",
    # "Run openssl-tests", with the OpenSSL that is installed
    "openssl": "cd openssl-tests && " + TEST + "--locked -- --include-ignored",
    # builds and lints: one result each
    "no-std": "cargo build --offline --locked --lib -p rustls $(admin/all-features-except std,brotli,read_buf rustls)",
    "doc": "RUSTDOCFLAGS='-Dwarnings' cargo doc --offline --locked --all-features --no-deps --document-private-items -p rustls",
    "fmt": "cargo fmt --all -- --check",
    "clippy": "cargo clippy --offline --locked --package rustls --no-default-features --all-targets -- --deny warnings"
              " && cargo clippy --offline --locked --package rustls --all-features --all-targets -- --deny warnings",
}
BOGO = ("bogo-aws-lc-rs", "bogo-ring")
# What the published copy of BoringSSL leaves out; any key will do.
KEYS = {
    "rsa_1024": "RSA -pkeyopt rsa_keygen_bits:1024",
    "rsa_2048": "RSA -pkeyopt rsa_keygen_bits:2048",
    "ecdsa_p256": "EC -pkeyopt ec_paramgen_curve:P-256",
    "ecdsa_p384": "EC -pkeyopt ec_paramgen_curve:P-384",
    "ecdsa_p521": "EC -pkeyopt ec_paramgen_curve:P-521",
    "ed25519": "ED25519",
    "channel_id": "EC -pkeyopt ec_paramgen_curve:P-256",
}
GO_MOD = """module boringssl.googlesource.com/boringssl.git

go 1.24.0

require golang.org/x/crypto {crypto}
"""


def fail(why):
    sys.exit(f"rustls_fork: {why}")


def run(command, tree, log):
    """Runs a shell command in `tree` with only loopback; its output goes to `log`."""
    inside = "ip link set lo up && " + command
    with open(log, "w") as out:
        return subprocess.run(["unshare", "-Urn", "bash", "-c", inside], cwd=tree, stdout=out,
                              stderr=subprocess.STDOUT).returncode


def results_of(log):
    """{test: result} from cargo's output; a test's name has its program's before it."""
    program, found, said = "", {}, 0
    with open(log, errors="replace") as lines:
        for line in lines:
            if head := re.match(r"\s+(?:Running|Doc-tests) (?:unittests )?(\S+)", line):
                program = head[1]
            elif total := re.match(r"test result: .*? (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) meas", line):
                said += sum(map(int, total.groups()))
            # not only at the start of a line: what a test prints may come before it
            elif test := re.search(r"test (\S+(?: - .+?)?) (?:- should panic )?\.\.\. (.*)$", line):
                # a doctest's name has its line, which moves with every edit above it
                name = re.sub(r" \(line \d+\)", "", test[1])
                result = re.match(r"ok|FAILED|ignored", test[2])
                name, count = f"{program} {name}", 1
                while (key := name if count == 1 else f"{name} #{count}") in found:
                    count += 1
                found[key] = result[0] if result else "measured"
    if len(found) != said:
        fail(f"{log}: cargo counts {said} tests and {len(found)} were found")
    return found


def go_runner(work, boringssl):
    """Builds BoGo's runner from a BoringSSL tree, without the network."""
    if boringssl is None:
        copies = glob.glob(os.path.expanduser(
            "~/.cargo/registry/src/index.crates.io-*/btls-sys-*/deps/boringssl"))
        if not copies:
            fail("no BoringSSL source for BoGo; name one with --boringssl")
        boringssl = sorted(copies)[-1]
    cached = sorted(glob.glob(os.path.expanduser("~/go/pkg/mod/golang.org/x/crypto@v*")))
    if not cached:
        fail("Go has no copy of golang.org/x/crypto for BoGo's runner")
    source = os.path.join(work, "boringssl")
    runner = os.path.join(source, "ssl/test/runner")
    if not os.path.exists(runner):
        shutil.copytree(os.path.join(boringssl, "ssl/test/runner"), runner)
        shutil.copytree(os.path.join(boringssl, "util/testresult"),
                        os.path.join(source, "util/testresult"))
        with open(os.path.join(source, "go.mod"), "w") as out:
            out.write(GO_MOD.format(crypto=cached[-1].rsplit("@", 1)[1]))
    for name, kind in KEYS.items():
        key = os.path.join(runner, f"{name}_key.pem")
        if not os.path.exists(key):
            subprocess.run(["openssl", "genpkey", "-algorithm", *kind.split(), "-out", key],
                           stderr=subprocess.DEVNULL, check=True)
    env = dict(os.environ, GOPROXY="off", GOFLAGS="-mod=mod", GONOSUMDB="*", GONOSUMCHECK="1")
    subprocess.run(["go", "test", "-c", "-o", "runner.test"], cwd=runner, env=env, check=True)
    return runner


def answers_of(log):
    """{failed test: what its two sides said} from the runner's output."""
    with open(log, errors="replace") as file:
        blocks = re.split(r"(?m)^(?=[A-Z]+ \([^)]+\)$)", file.read())
    found = {}
    for block in blocks:
        if name := re.match(r"FAILED \((.+)\)", block):
            got = block.split("\nwant:\n")[0]
            said = re.findall(r"^\t\t(:\w+:)$|^\tlocal: (.*)$|^(TLS error: .*)$", got, re.M)
            said = ["".join(one) for one in said]
            # whether the runner sees the end or a reset is a race
            said = ["closed" if re.search(r"(EOF|reset by peer|broken pipe)\"$", one) else one for one in said]
            found[name[1]] = "; ".join(said)
    return found


def bogo(step, tree, work, log, boringssl):
    provider = step.removeprefix("bogo-")
    runner = go_runner(work, boringssl)
    for key in glob.glob(os.path.join(tree, "bogo/keys/*")):
        shutil.copy(key, os.path.join(work, "boringssl"))
    config, results = os.path.join(work, f"{step}.json"), os.path.join(work, f"{step}.results")
    define = {"ring": "-DRING", "aws-lc-rs": "-DAWS_LC_RS"}[provider]
    shim = os.path.join(os.environ.get("CARGO_TARGET_DIR", os.path.join(tree, "target")), "debug/bogo")
    code = run(f"cpp -P {define} bogo/config.json.in > {config}"
               f" && cd bogo && cargo build --offline --locked"
               f" && export BOGO_SHIM_PROVIDER={provider} && cd {runner}"
               f" && ./runner.test -shim-path {shim} -shim-config {config} -pipe"
               f" -allow-unimplemented -num-workers 12 -json-output {results} -test.timeout 1800s",
               tree, log)
    if not os.path.exists(results):
        return code, {}
    with open(results) as file:
        tests = json.load(file)["tests"]
    answers = answers_of(log)
    return code, {name: " ".join(filter(None, [test["actual"], answers.get(name)]))
                  for name, test in tests.items()}


def git(repo, *args, **options):
    run = subprocess.run(["git", "-C", repo, *args], text=True, stdout=subprocess.PIPE, **options)
    if run.returncode:
        fail(f"`git {args[0]}` failed in {repo}")
    return run.stdout.strip()


def pinned():
    """(tag, its commit, the fork's commit) from the head of the diff in teapot."""
    with open(DIFF) as file:
        head = file.read(1000)
    found = re.search(r"^rustls (\S+) is ([0-9a-f]{40})\nthe fork is ([0-9a-f]{40})\n", head, re.M)
    return found.groups() if found else fail(f"{DIFF} does not say what it is")


def branch_of(clone):
    """(tag, its commit, the branch's commit) of what is checked out in a clone."""
    branch = git(clone, "branch", "--show-current")
    if not branch.startswith("teapot-") or git(clone, "status", "--porcelain"):
        fail(f"{clone} is not on a teapot-VERSION branch, or has changes")
    tag = "v/" + branch.removeprefix("teapot-")
    return tag, git(clone, "rev-parse", tag + "^{commit}"), git(clone, "rev-parse", "HEAD")


def published_crate(name):
    """{path: content} of a crate on crates.io, from cargo's cache if it is there."""
    cached = glob.glob(os.path.expanduser(f"~/.cargo/registry/cache/index.crates.io-*/{name}.crate"))
    try:
        with (open(cached[0], "rb") if cached else
              urllib.request.urlopen(f"https://static.crates.io/crates/rustls/{name}.crate", timeout=60)) as file:
            crate = file.read()
    except OSError as error:
        fail(f"no {name} from crates.io to compare with: {error}")
    with tarfile.open(fileobj=io.BytesIO(crate)) as archive:
        return {member.name.removeprefix(name + "/"): archive.extractfile(member).read() for member in archive}


def dependencies(manifest, shared):
    """What a Cargo.toml asks for, with what it takes from the workspace, `shared`."""
    found = {}
    for target, tables in {"": manifest, **manifest.get("target", {})}.items():
        for kind in ("dependencies", "build-dependencies"):
            for name, asked in tables.get(kind, {}).items():
                parts = [asked]
                if isinstance(asked, dict) and asked.get("workspace"):
                    parts = [shared.get(name, {}), {key: asked[key] for key in asked if key != "workspace"}]
                parts = [{"version": part} if isinstance(part, str) else part for part in parts]
                features = sorted(feature for part in parts for feature in part.get("features", []))
                merged = {"optional": False, "default-features": True}
                for part in parts:
                    merged.update(part)
                found[target, kind, name] = {**merged, "features": features}
    return found


def check_published(repo, tag, base):
    """The release's commit is what the crate on crates.io was made from: each file of
    the crate, and nothing beside them that cargo could read or run."""
    name = f"rustls-{tag.removeprefix('v/')}"
    crate = published_crate(name)
    # git's kind and content of each file; `cargo package` puts the target of a link in the crate
    kinds = {}
    for line in git(repo, "ls-tree", "-r", base).splitlines():
        kind, path = line.split("\t")
        kinds[path] = kind.split()[0]

    def content(path):
        if path not in kinds:
            return None
        body = subprocess.run(["git", "-C", repo, "show", f"{base}:{path}"], check=True, stdout=subprocess.PIPE).stdout
        if kinds[path] == "120000":
            return content(posixpath.normpath(posixpath.join(posixpath.dirname(path), body.decode())))
        return body

    if missing := {*WRITTEN_BY_CARGO, *MOVED_BY_CARGO} - set(crate):
        fail(f"{name} on crates.io does not have {sorted(missing)}")
    if json.loads(crate[".cargo_vcs_info.json"])["git"]["sha1"] != base:
        fail(f"{name} on crates.io was not made from {base}")
    for path, body in crate.items():
        if path not in WRITTEN_BY_CARGO and content(MOVED_BY_CARGO.get(path, "rustls/" + path)) != body:
            fail(f"{path} is not the same in {tag} and in {name} on crates.io")
    for path in kinds:
        inside = path.removeprefix("rustls/")
        if path != inside and inside not in crate and not inside.startswith(LEFT_OUT_BY_CARGO):
            fail(f"{path} of {tag} is not in {name} on crates.io")
    # A build from git takes these from the workspace, which is not in the crate.
    ours = dependencies(tomllib.loads(content("rustls/Cargo.toml").decode()),
                        tomllib.loads(content("Cargo.toml").decode())["workspace"]["dependencies"])
    if ours != dependencies(tomllib.loads(crate["Cargo.toml"].decode()), {}):
        fail(f"{tag} does not have the dependencies of {name} on crates.io")
    print(f"{tag} is {base}: the same {len(crate) - len(WRITTEN_BY_CARGO)} files and dependencies as on crates.io")


def move(args):
    _, old_base, old_fork = pinned()
    tag, branch = "v/" + args.version, "teapot-" + args.version
    if git(args.clone, "status", "--porcelain"):
        fail(f"{args.clone} has changes")
    # from rustls itself; git refuses if the clone has another commit under this tag
    git(args.clone, "fetch", "--no-tags", UPSTREAM, f"refs/tags/{tag}:refs/tags/{tag}")
    base = git(args.clone, "rev-parse", tag + "^{commit}")
    check_published(args.clone, tag, base)
    git(args.clone, "switch", "-c", branch, base)
    if subprocess.run(["git", "-C", args.clone, "cherry-pick", f"{old_base}..{old_fork}"]).returncode:
        fail(f"our commits need work on {tag}: resolve, `git cherry-pick --continue`, then `test`")
    print(f"{branch} is ready to test")


def test(args):
    tag, base, fork = branch_of(args.clone)
    check_published(args.clone, tag, base)
    work = os.path.join(os.path.abspath(args.clone), "target/fork-test")
    results = []
    for label, commit in (("release", base), ("fork", fork)):
        tree = os.path.join(work, label)
        if os.path.exists(tree):
            git(tree, "checkout", "--detach", commit)
        else:
            git(args.clone, "worktree", "add", "--detach", tree, commit)
        subprocess.run(["cargo", "fetch", "--locked"], cwd=tree, check=True)
        os.environ["CARGO_TARGET_DIR"] = os.path.join(work, label + "-target")
        print(f"{label} {commit}")
        results.append(os.path.join(work, label + ".results"))
        suite(argparse.Namespace(tree=tree, out=results[-1], only=args.only, boringssl=args.boringssl))
    compare(argparse.Namespace(before=results[0], after=results[1]))


def pin(args):
    tag, base, fork = branch_of(args.clone)
    check_published(args.clone, tag, base)
    diff = subprocess.run(["git", "-C", args.clone, "diff", "--no-ext-diff", "--no-color", "--no-renames",
                           "--full-index", base, fork], check=True, stdout=subprocess.PIPE).stdout
    with open(DIFF, "wb") as file:
        file.write(HEAD.format(tag=tag, base=base, fork=fork).encode() + diff)
    manifest = os.path.join(REPO, "Cargo.toml")
    with open(manifest) as file:
        text = file.read()
    text, count = re.subn(rf'(?m)^(rustls = {{ git = "{FORK}", rev = ")[0-9a-f]{{40}}', rf"\g<1>{fork}", text)
    if count != 1:
        fail("Cargo.toml has no rustls line in [patch.crates-io]")
    with open(manifest, "w") as file:
        file.write(text)
    check_diff(args.clone)
    print(f"pinned {fork}. Push it, build once without --locked, and commit Cargo.lock too")


def check_diff(repo):
    """Our commits follow the release in one line, and are what the diff in teapot says."""
    tag, base, fork = pinned()
    commits = git(repo, "rev-list", "--parents", "--reverse", f"{base}..{fork}").splitlines()
    parent = base
    for commit in commits:
        if commit.split()[1:] != [parent]:
            fail(f"{commit.split()[0]} does not follow {parent}: the fork is not {tag} and our commits")
        parent = commit.split()[0]
    if parent != fork or not commits:
        fail(f"{fork} is not {tag} and our commits")
    objects = os.path.join(repo, git(repo, "rev-parse", "--git-path", "objects"))
    with tempfile.TemporaryDirectory(prefix="teapot-rustls-fork-") as work:
        # writes nothing into `repo`, which is cargo's
        env = dict(os.environ, GIT_INDEX_FILE=os.path.join(work, "index"), GIT_OBJECT_DIRECTORY=work,
                   GIT_ALTERNATE_OBJECT_DIRECTORIES=objects)
        git(repo, "read-tree", base, env=env)
        git(repo, "apply", "--cached", "--whitespace=nowarn", DIFF, env=env)
        tree = git(repo, "write-tree", env=env)
    if tree != git(repo, "rev-parse", fork + "^{tree}"):
        fail(f"notes/rustls-fork.diff is not the difference between {tag} and {fork}")
    print(f"rustls is {tag} and {len(commits)} commits of ours, as in notes/rustls-fork.diff")


def check_crate(source, manifest):
    """The same for the rustls of a build: its source and Cargo.toml by `cargo metadata`."""
    fork = pinned()[2]
    if source != f"git+{FORK}?rev={fork}#{fork}":
        fail(f"teapot is built with rustls from {source}, and notes/rustls-fork.diff is for {fork}")
    checkout, inside = os.path.split(os.path.dirname(manifest))
    if inside != "rustls" or git(checkout, "rev-parse", "--show-prefix"):
        fail(f"{manifest} is not the rustls of the fork")  # cargo looks for the name everywhere in it
    if git(checkout, "rev-parse", "HEAD") != fork or git(checkout, "status", "--porcelain", "-uno"):
        fail(f"{checkout} was changed: remove it, and cargo makes it again")
    check_diff(checkout)
    return checkout


def check(args):
    run = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=REPO,
                         stdout=subprocess.PIPE)
    if run.returncode:
        fail("`cargo metadata` failed, so nothing is known about teapot's rustls")
    found = [crate for crate in json.loads(run.stdout)["packages"] if crate["name"] == "rustls"]
    if len(found) != 1:
        fail(f"teapot is built with {len(found)} crates named rustls, not one")
    checkout = check_crate(found[0]["source"], found[0]["manifest_path"])
    if args.published:
        check_published(checkout, *pinned()[:2])


def suite(args):
    tree, out = os.path.abspath(args.tree), os.path.abspath(args.out)
    if not os.path.exists(os.path.join(tree, "rustls/src/lib.rs")):
        fail(f"{tree} is not a checkout of rustls")
    work = out + ".logs"
    os.makedirs(work, exist_ok=True)
    steps = args.only.split(",") if args.only else [*STEPS, *BOGO]
    lines = []
    for step in steps:
        log = os.path.join(work, step + ".log")
        if step in BOGO:
            code, found = bogo(step, tree, work, log, args.boringssl)
        elif step in STEPS:
            code = run(STEPS[step], tree, log)
            found = results_of(log)
        else:
            fail(f"no step {step}; there are {', '.join([*STEPS, *BOGO])}")
        lines += [f"{step} | {name} | {result}" for name, result in sorted(found.items())]
        lines.append(f"{step} | (exit) | {code}")
        words = [result.split()[0] for result in found.values()]
        counts = {word: words.count(word) for word in sorted({*words})}
        print(f"{step}: exit {code}", *(f"{n} {result}" for result, n in counts.items()),
              sep=", ", flush=True)
    with open(out, "w") as file:
        file.write("\n".join(lines) + "\n")


def read(path):
    with open(path) as file:
        rows = [line.rstrip("\n").rsplit(" | ", 1) for line in file]
    return dict(rows)


def compare(args):
    before, after = read(args.before), read(args.after)
    differ = [name for name in before if after.get(name) != before[name]]
    added = [name for name in after if name not in before]
    for name in differ:
        print(f"  {name}: {before[name]} before, {after.get(name, 'not there')} after")
    bad = [name for name in added if after[name] not in ("ok", "PASS")]
    for name in bad:
        print(f"  {name}: new, {after[name]}")
    print(f"{len(before)} results before, {len(differ)} differ; {len(added)} new, {len(bad)} of them not ok")
    sys.exit(1 if differ or bad else 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("move")
    command.add_argument("clone")
    command.add_argument("version")
    command.set_defaults(run=move)
    command = commands.add_parser("test")
    command.add_argument("clone")
    command.add_argument("--only")
    command.add_argument("--boringssl")
    command.set_defaults(run=test)
    command = commands.add_parser("pin")
    command.add_argument("clone")
    command.set_defaults(run=pin)
    command = commands.add_parser("check")
    command.add_argument("--published", action="store_true")
    command.set_defaults(run=check)
    command = commands.add_parser("suite")
    command.add_argument("tree")
    command.add_argument("out")
    command.add_argument("--only")
    command.add_argument("--boringssl")
    command.set_defaults(run=suite)
    command = commands.add_parser("compare")
    command.add_argument("before")
    command.add_argument("after")
    command.set_defaults(run=compare)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
