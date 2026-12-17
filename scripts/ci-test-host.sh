#!/usr/bin/env bash
# ci-test-host.sh (bn-1ct1r): give a CI runner every facility of the host the
# tests need. ci.yml runs it in each job that runs tests; there
# TEAPOT_REQUIRE_ALL_TESTS=1 makes a test whose facility is missing FAIL
# (teapot_test_support::facility), so a runner that loses one goes red instead
# of passing what it never ran. The facilities CI cannot give are named in
# ci.yml's TEAPOT_ALLOW_MISSING, with the reason.
#
# NOT VERIFIED when this was written (it runs only on a hosted runner): that
# the real-sshd tests pass with Ubuntu's sshd in /usr/sbin, and that the
# AppArmor sysctl below is enough on the image of the day (browser-tests.yml
# makes the same move). The first CI run is the check.
set -euo pipefail

sudo apt-get update
# libnss3-tools: certutil for the trust-store tests (bn-2mxd).
# openssh-server: the sshd binary; the real-sshd tests start their own, as
#   this user, on a socket they hold (`sshd -i`), never the system service.
# zsh, fish: the printed-command tests read each line in every shell.
# python3-requests, python3-httpx, python3-h2: the interop clients.
# unzip: the bun release below.
sudo apt-get install -y --no-install-recommends \
    libnss3-tools openssh-server zsh fish \
    python3-requests python3-httpx python3-h2 unzip
# The package starts the system sshd on port 22; nothing here uses it.
sudo systemctl disable --now ssh.socket ssh.service >/dev/null 2>&1 || true

# Node and Bun: clients of the HTTP/1.1 and HTTP/2 qualification suites
# (interop, m6_http2_interop), which CI's allow list never covers. The hosted
# image has Node; say so plainly if it ever does not. Bun from its release
# zip, pinned with its checksum (bn-38jm1): bun 1.2.0 (npm, before) dropped
# the arguments after `bun -e <code>`, so the client fetched "[eval]".
command -v node >/dev/null || {
    echo "::error::no node on this runner; the interop qualification suites need it (bn-1ct1r)"
    exit 1
}
BUN_VERSION=1.4.5
BUN_SHA256=94559b3b528995a49452f9f2404cec74f2efd7d06e0a000a8cd214b02c3666eb # bun-linux-x64.zip, from the release's SHASUMS256.txt
if [ "$(uname -m)" != x86_64 ]; then
    echo "::error::the pinned bun is the x86_64 build; this runner is $(uname -m) (bn-38jm1)"
    exit 1
fi
bun_dir=$(mktemp -d)
curl -fsSL --retry 3 -o "$bun_dir/bun.zip" \
    "https://github.com/oven-sh/bun/releases/download/bun-v$BUN_VERSION/bun-linux-x64.zip"
echo "$BUN_SHA256  $bun_dir/bun.zip" | sha256sum --check --strict
unzip -q "$bun_dir/bun.zip" -d "$bun_dir"
sudo install -m 0755 "$bun_dir/bun-linux-x64/bun" /usr/local/bin/bun
[ "$(/usr/local/bin/bun --version)" = "$BUN_VERSION" ] || {
    echo "::error::bun at /usr/local/bin is not $BUN_VERSION (bn-38jm1)"
    exit 1
}
[ "$(command -v bun)" = /usr/local/bin/bun ] || {
    echo "::error::another bun ($(command -v bun)) comes first on PATH (bn-38jm1)"
    exit 1
}

# Unprivileged user namespaces: the private-network labs (`unshare -Urn` with
# a dummy link, `unshare -Urnpm`). Recent Ubuntu images restrict them with
# AppArmor; lift that on this ephemeral VM, as browser-tests.yml does.
probe() {
    unshare -Urnpm --fork --mount-proc true &&
        unshare -Urn ip link add d0 type dummy
}
if ! probe 2>/dev/null; then
    echo "unprivileged user namespaces are refused; lifting the AppArmor restriction on this runner"
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true
fi
probe || {
    echo "::error::unprivileged user namespaces do not work on this runner, so the private-network tests cannot run (bn-1ct1r)"
    exit 1
}

# What the tests will find, in the log.
for tool in /usr/sbin/sshd ssh script curl zsh fish node bun python3 unshare ip certutil; do
    printf '%-16s %s\n' "$tool" "$(command -v "$tool" || echo MISSING)"
done
