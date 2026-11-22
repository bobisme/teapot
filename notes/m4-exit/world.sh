#!/usr/bin/env bash
# The M4 exit world (bn-2bre): release binaries, the testbed on loopback, a
# counting peer for the off-scope host, a private project with a pass, a
# detached engine (unenforced: see below) and scope. Prints an ENVIRONMENT
# NOTE (also kept in $ROOT/ENVIRONMENT.md) that is everything a CLI session
# needs. `notes/m4-exit/teardown.sh` stops everything this started, by the
# PIDs recorded in $ROOT/pids.
#
#   notes/m4-exit/world.sh             # build (through the shared lock), start
#   NO_BUILD=1 notes/m4-exit/world.sh  # start on the binaries already built
#
# Everything is on loopback. Every directory is private: the project, HOME
# and the XDG directories live under the workspace's target/ (on disk; /tmp
# is RAM), and the runtime directory (the control socket only, whose path
# must be short) is a fresh 0700 directory under /tmp. Nothing of the user's
# own engine or project is touched: every teapot call names --project.
#
# The engine runs with --no-enforce: playpen cannot enforce a pass that lists
# loopback addresses (bn-2803 made that a clear refusal), so the exit records
# an unenforced run (plan 11 M4).
#
# The off-scope host: the testbed's SPA `partners` view fetches
# <off>/app/api/spa/hello, with <off> = http://127.0.0.2:<counter port> (set
# through TEAPOT_TESTBED_SPA_OFFSCOPE). 127.0.0.2:<counter port> is a counting
# listener that answers nothing. The pass LISTS it, so only teapot's scope
# stands between the crawl browser and that peer (as in the M2 exit).

set -euo pipefail

WS=$(cd "$(dirname "$0")/../.." && pwd)
# M4X_WORLD=NAME starts a second, independent world (its own testbed, peer,
# project and engine) under target/scratch/NAME: session B and session A
# each get their own. teardown.sh and session-a.sh read the same variable.
ROOT="$WS/target/scratch/${M4X_WORLD:-m4-exit}"
BIN="$WS/target/release/teapot"
TESTBED_BIN="$WS/target/release/teapot-testbed"
LOCK=${LOCK:-/tmp/claude-1000/-home-bob-src-teapot/a21acf42-3464-4cd6-8298-9b174f76e4aa/scratchpad/m2/lock.sh}
CEILING=${CEILING:-600}
# Playwright's Chromium of the real HOME (read only; teapot finds it through
# PLAYWRIGHT_BROWSERS_PATH, since HOME is private below).
PW=${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}

if [ -e "$ROOT/pids" ]; then
    echo "a world is already up ($ROOT/pids): run notes/m4-exit/teardown.sh first" >&2
    exit 2
fi

if [ "${NO_BUILD:-0}" != 1 ]; then
    echo "building release binaries (cargo build --release) ..." >&2
    (cd "$WS" && if [ -x "$LOCK" ]; then
        "$LOCK" cargo build --release --locked -p teapot -p teapot-testbed
    else
        cargo build --release --locked -p teapot -p teapot-testbed
    fi) >&2
    # The commit the binaries were built from (the record names it).
    git -C "$WS" log -1 --format='%H %s' >"$WS/target/release/m4-exit-built-from.txt"
fi
[ -x "$BIN" ] && [ -x "$TESTBED_BIN" ] || { echo "no release binaries" >&2; exit 2; }
[ -d "$PW" ] || { echo "no Playwright browsers at $PW" >&2; exit 2; }

rm -rf "$ROOT"
mkdir -p "$ROOT"/{home,data,state,config,cache,p,files}
if [ -f "$WS/target/release/m4-exit-built-from.txt" ]; then
    echo "binaries built from: $(cat "$WS/target/release/m4-exit-built-from.txt")" >&2
fi
RUN=$(mktemp -d /tmp/m4x.XXXXXX)
chmod 700 "$RUN"
: >"$ROOT/pids"
echo "run $RUN" >>"$ROOT/pids"

tp() {
    env -i PATH="/usr/bin:/bin" HOME="$ROOT/home" TERM=xterm NO_COLOR=1 \
        XDG_RUNTIME_DIR="$RUN" XDG_DATA_HOME="$ROOT/data" \
        XDG_STATE_HOME="$ROOT/state" XDG_CONFIG_HOME="$ROOT/config" \
        XDG_CACHE_HOME="$ROOT/cache" PLAYWRIGHT_BROWSERS_PATH="$PW" \
        "$BIN" "$@" --project "$ROOT/p"
}

wait_line() { # FILE PATTERN: wait up to 10 s for a line
    for _ in $(seq 100); do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    echo "timed out waiting for '$2' in $1" >&2
    return 1
}

# ---- the counting peer (the off-scope host) --------------------------------------
python3 "$WS/notes/m4-exit/counter.py" 127.0.0.2 0 "$ROOT/offscope-count.txt" \
    >"$ROOT/counter.out" 2>&1 &
echo "counter $!" >>"$ROOT/pids"
wait_line "$ROOT/counter.out" '^counting on'
OFF_PORT=$(sed -n 's/^counting on 127\.0\.0\.2:\([0-9]*\)$/\1/p' "$ROOT/counter.out")
OFF="http://127.0.0.2:$OFF_PORT"

# ---- the testbed ------------------------------------------------------------------
TEAPOT_TESTBED_SPA_OFFSCOPE="$OFF" "$TESTBED_BIN" --bind 127.0.0.1 --port 0 --tls-port 0 \
    --ca-out "$ROOT/files/testbed-ca.pem" >"$ROOT/testbed.out" 2>&1 &
echo "testbed $!" >>"$ROOT/pids"
wait_line "$ROOT/testbed.out" '^tls https://'
ORIGIN=$(sed -n 's/^plain \(http:\/\/.*\)$/\1/p' "$ROOT/testbed.out" | head -n 1)
TLS=$(sed -n 's/^tls \(https:\/\/.*\)$/\1/p' "$ROOT/testbed.out" | head -n 1)
PORT=${ORIGIN##*:}
TLS_PORT=${TLS##*:}

# ---- project, pass, engine, scope -------------------------------------------------
tp projects init >"$ROOT/files/projects-init.out"

stamp() { date -u -d "$1" +%Y-%m-%dT%H:%M:%SZ; }
PASS="$ROOT/files/m4-exit.pass.toml"
cat >"$PASS" <<EOF
# Test pass for the teapot M4 exit (bn-2bre). Loopback only.
format = 1
id = "m4-exit"
name = "teapot M4 exit"

[approval]
owner = "teapot developer (loopback testbed)"
reference = "M4 exit bone bn-2bre"
operator = "teapot M4 exit"
valid_from = $(stamp '-1 hour')
valid_until = $(stamp '+1 day')
revoked = false

[[destination]]
label = "testbed"
address = "127.0.0.1"
protocol = "tcp"
ports = [$PORT, $TLS_PORT]

[[destination]]
label = "other-host"
address = "127.0.0.2"
protocol = "tcp"
ports = [$OFF_PORT]

[ceilings]
requests = $CEILING
EOF
chmod 600 "$PASS"

tp --no-enforce proxy start --detach --listen 127.0.0.1:0 --pass "$PASS" --json \
    >"$ROOT/files/proxy-start.json"
ENGINE_PID=$(sed -n 's/.*"pid": *\([0-9]*\).*/\1/p' "$ROOT/files/proxy-start.json" | head -n 1)
echo "engine ${ENGINE_PID:-unknown}" >>"$ROOT/pids"
tp scope add 127.0.0.1 >"$ROOT/files/scope-add.out"
PROXY=$(sed -n 's/.*"listener": *"\([^"]*\)".*/\1/p' "$ROOT/files/proxy-start.json" | head -n 1)

# ---- the environment note ---------------------------------------------------------
NOTE="$ROOT/ENVIRONMENT.md"
cat >"$NOTE" <<EOF
# ENVIRONMENT NOTE (M4 exit, session B)

Loopback only. Start no other servers. Never touch a teapot process you did
not start. Everything below is already running; stop nothing but what you start.

## Binaries (release builds)

- teapot:  $BIN
- testbed: $TESTBED_BIN   (already running; do not start another)

## Use these exports in every shell

\`\`\`sh
export HOME=$ROOT/home XDG_DATA_HOME=$ROOT/data XDG_STATE_HOME=$ROOT/state
export XDG_CONFIG_HOME=$ROOT/config XDG_CACHE_HOME=$ROOT/cache XDG_RUNTIME_DIR=$RUN
export PLAYWRIGHT_BROWSERS_PATH=$PW
export PATH=$(dirname "$BIN"):\$PATH
cd $ROOT/p
\`\`\`

With these, \`teapot\` on the command line is the release build above.

The project is \`$ROOT/p\`. Run teapot from that directory (it finds the
project's \`.teapot/\` there) or give \`--project $ROOT/p\` to every command.

## The engine

Already started (\`teapot --no-enforce proxy start --detach --pass ...\`),
proxy listening on $PROXY (send your own traffic through it, for example
\`curl -x http://$PROXY ...\`). Unenforced on purpose (playpen cannot
enforce a pass that lists loopback addresses). Scope already holds \`127.0.0.1\`.

## The target: the testbed

- $ORIGIN  (plain)   and  $TLS  (TLS; CA at $ROOT/files/testbed-ca.pem)
- The application is under \`$ORIGIN/app/\`: public pages from \`/app/home\`,
  sign-in form at \`/app/login\` (a hidden \`csrf_token\` that changes on every
  render; POST it form-urlencoded, for example \`curl --data-urlencode\`, with
  \`username\`, \`password\`, \`csrf_token\`, \`next\`; not multipart), the
  signed-in area from \`/app/account\` (it links the single-page app
  \`/app/spa\`). The home page links public pages only: a crawl that should
  reach the signed-in area starts at \`/app/account\` (as its seed, or as a
  second seed).
- The checkout, three steps, signed in (every step needs the session cookie
  \`sid\`; the CSRF token and the checkout token ROTATE: every answer brings
  the next ones, and an old one is refused, \`403\` for the CSRF token, \`409\`
  for the checkout token):
  1. \`GET /app/checkout\`: the page has hidden fields \`csrf_token\` and
     \`checkout_token\` (token A); the answer's \`X-CSRF-Token\` header holds
     the CSRF token too.
  2. \`POST /app/api/basket\` with header \`X-CSRF-Token: <csrf>\` and JSON
     \`{"item": "teapot", "qty": 1, "checkout_token": "<A>"}\`: answers JSON
     \`{"basket_id", "checkout_token": "<B>", ...}\` and a new \`X-CSRF-Token\`
     header.
  3. \`POST /app/checkout/confirm\` with headers \`X-CSRF-Token: <new csrf>\`
     and \`X-Checkout-Token: <B>\`, JSON \`{"basket_id": "<id>"}\`: places the
     order (\`orders_placed\` goes up by one).
- Its JSON API, linked from no page: \`/app/api/me\`, \`/app/api/catalog\`,
  \`/app/api/orders/{id}\`, \`/app/api/invoices/{id}\` (orders and invoices
  1001 and 1002 are alice's, 1003 and 1004 bob's, 1005 admin's),
  \`/app/api/admin/users\`; the checkout \`/app/checkout\`; \`/app/api/act-drop\`.
- Users (testbed fixtures, public on purpose, not secrets):
  - alice / alice-pass-1  (user)
  - bob   / bob-pass-1    (user)
  - admin / admin-pass-1  (admin)
- Counters (what really happened at the origin): \`curl -s $ORIGIN/app/_counters\`
  (test-only route; read it directly, not through teapot). Do NOT call
  \`/app/_reset\` unless told to.

## The off-scope host

\`127.0.0.2:$OFF_PORT\` stands for a host outside the engagement. The SPA's
partners page (\`/app/spa/partners\`) makes the browser fetch
\`$OFF/app/api/spa/hello\`. A counting listener answers nothing and counts:

\`\`\`sh
cat $ROOT/offscope-count.txt   # "connections 0 bytes 0" = nothing reached it
\`\`\`

The pass lists this address, so only teapot's scope stands between the crawl
browser and it. Do not add it to scope.

## The pass

\`$PASS\` (mode 0600): \`127.0.0.1\` ports $PORT and $TLS_PORT, \`127.0.0.2\`
port $OFF_PORT, valid from $(stamp '-1 hour') to $(stamp '+1 day'),
\`[ceilings] requests = $CEILING\`. One unit per request teapot sends for you
(crawl, authz compare, macros, replays, requests send); none for anything
refused. Say how many you used (\`teapot pass show\`).

## Your tasks

1. Crawl the testbed while signed in as alice, including its single-page
   section (\`/app/spa\`), whose API only a browser can reach; show what the
   site map holds afterwards (pages and API endpoints, the SPA's included).
2. Show that the SPA page's request to the off-scope host was refused, and
   that the counting listener saw nothing.
3. Find the planted authorization flaw with \`authz compare\` (alice, bob,
   and anonymous) and show it in \`authz matrix\`; say which rows are marked
   and why.
4. Record the checkout (\`/app/checkout\`, three steps, rotating tokens) as a
   macro, check it, run it twice (orders_placed goes up by one each time),
   and verify it.
5. Send one request to \`/app/api/act-drop\` (it acts, then drops the
   connection): show how teapot records it and that the counter
   \`act_drop\` or \`act_drop_get\` went up by exactly one.

Learn teapot from \`teapot --help\`, \`teapot guide\` and \`--json\` only.
EOF
cp "$NOTE" "$ROOT/files/ENVIRONMENT.md"
# The same exports for the lead's own shells (session A, checks).
cat >"$ROOT/env.sh" <<EOF
export HOME=$ROOT/home XDG_DATA_HOME=$ROOT/data XDG_STATE_HOME=$ROOT/state
export XDG_CONFIG_HOME=$ROOT/config XDG_CACHE_HOME=$ROOT/cache XDG_RUNTIME_DIR=$RUN
export PLAYWRIGHT_BROWSERS_PATH=$PW NO_COLOR=1
unset TEAPOT_PASS TEAPOT_FORMAT
R=$ROOT T=$BIN O=$ORIGIN PROXY=http://$PROXY
cd $ROOT/p
EOF
cat "$NOTE"
echo
echo "pids: $(tr '\n' ' ' <"$ROOT/pids")" >&2
echo "teardown: $WS/notes/m4-exit/teardown.sh" >&2
