#!/usr/bin/env bash
# The M4 views in the real `teapot` TUI, in a real pty, driven through
# `vessel` (bn-1eo8). A MANUAL check, not CI: it needs `vessel`, `curl` and
# the debug binaries (`cargo build -p teapot -p teapot-testbed`), it runs
# for about two minutes, and it reads the terminal the way a person does.
#
#   crates/teapot-tui/tests/manual/m4_vessel.sh            # run, clean up
#   KEEP=1 crates/teapot-tui/tests/manual/m4_vessel.sh     # keep the snapshots
#   STRICT=1 ...                                           # see `snap` below
#
# The world: a testbed on loopback; a private project under
# target/scratch/m4-vessel/ with private HOME and XDG directories (the socket
# directory alone is a short directory under /tmp, since a socket path is
# short); alice and bob logged in to the testbed out of band, their `sid`
# cookies and passwords made sessions; alice's traffic sent with
# `requests send --session alice`; `authz compare` as bob and anon, so the
# matrix has the planted IDOR (`GET /app/api/orders/{id}`, bob `So`).
#
# The TUI is then driven at 80x24 and at 160x48: Sitemap (`3`), open the
# branches, `f` filters Flows by the IDOR endpoint; Sessions (`4`), Tab to
# the matrix, the surprising cell, Enter (the diff of its two flows), Esc;
# Tab to Macros; `?` help; quit. A text snapshot is taken at each step and
# asserted on, and no snapshot may hold a cookie or a password value (the
# diff's stored Cookie headers excepted: see `snap`).
#
# It answers no question in the TUI and types no confirmation phrase: every
# request to the testbed is sent by the CLI before the TUI starts.
#
# Everything it starts is recorded and stopped by PID or agent name; the
# person's own engine (another project, other sockets) is never touched.

set -euo pipefail

WS=$(cd "$(dirname "$0")/../../../.." && pwd)
BIN="$WS/target/debug/teapot"
TESTBED_BIN="$WS/target/debug/teapot-testbed"
ROOT="$WS/target/scratch/m4-vessel"
SNAPS="$ROOT/snaps"
AGENT="bn1eo8-m4-tui-$$"

[ -x "$BIN" ] && [ -x "$TESTBED_BIN" ] || {
    echo "build first: cargo build -p teapot -p teapot-testbed" >&2
    exit 2
}
command -v vessel >/dev/null || { echo "vessel is needed" >&2; exit 2; }

rm -rf "$ROOT"
mkdir -p "$ROOT"/{home,data,state,config,bin,snaps}
RUN=$(mktemp -d /tmp/m4v.XXXXXX)
chmod 700 "$RUN"
TESTBED_PID=""
SPAWNED=0

cleanup() {
    set +e
    if [ "$SPAWNED" = 1 ]; then
        vessel kill "$AGENT" >/dev/null 2>&1
    fi
    tp proxy stop --timeout 10 >/dev/null 2>&1
    if [ -n "$TESTBED_PID" ]; then
        kill "$TESTBED_PID" 2>/dev/null
        wait "$TESTBED_PID" 2>/dev/null
    fi
    rm -rf "$RUN"
    if [ "${KEEP:-0}" != 1 ]; then
        rm -rf "$ROOT"
    fi
}
trap cleanup EXIT

# teapot with the private environment, on the private project.
tp() {
    env -i PATH="/usr/bin:/bin" HOME="$ROOT/home" TERM=xterm NO_COLOR=1 \
        XDG_RUNTIME_DIR="$RUN" XDG_DATA_HOME="$ROOT/data" \
        XDG_STATE_HOME="$ROOT/state" XDG_CONFIG_HOME="$ROOT/config" \
        "$BIN" "$@" --project "$ROOT/p"
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# ---- the world -------------------------------------------------------------------

"$TESTBED_BIN" --port 0 --tls-port 0 >"$ROOT/testbed.out" 2>&1 &
TESTBED_PID=$!
for _ in $(seq 100); do
    grep -q '^plain http://' "$ROOT/testbed.out" && break
    sleep 0.1
done
ORIGIN=$(sed -n 's/^plain \(http:\/\/.*\)$/\1/p' "$ROOT/testbed.out" | head -n 1)
[ -n "$ORIGIN" ] || fail "the testbed did not start"
PORT=${ORIGIN##*:}
echo "testbed $ORIGIN (pid $TESTBED_PID)"

tp projects init >/dev/null

# Logs USER in out of band; prints the sid value.
log_in() {
    local user=$1 password=$2 token
    token=$(curl -s "$ORIGIN/app/login" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -n 1)
    curl -s -o /dev/null -D - -X POST "$ORIGIN/app/login" \
        --data-urlencode "username=$user" --data-urlencode "password=$password" \
        --data-urlencode "csrf_token=$token" --data-urlencode "next=/app/" |
        sed -n 's/^[Ss]et-[Cc]ookie: sid=\([^;]*\).*/\1/p' | tr -d '\r'
}

declare -a VALUES=() VALUE_NAMES=()
for pair in alice:alice-pass-1 bob:bob-pass-1; do
    user=${pair%%:*}
    password=${pair#*:}
    sid=$(log_in "$user" "$password")
    [ -n "$sid" ] || fail "no sid for $user"
    VALUES+=("$sid" "$password")
    VALUE_NAMES+=("$user's sid cookie" "$user's password")
    printf '%s\n' "$sid" >"$ROOT/$user-sid.txt"
    printf '%s\n' "$password" >"$ROOT/$user-pass.txt"
    chmod 600 "$ROOT/$user-sid.txt" "$ROOT/$user-pass.txt"
    tp sessions create "$user" --domain 127.0.0.1 --cookie "sid=@$ROOT/$user-sid.txt" \
        --origin "$ORIGIN" --secret "password=@$ROOT/$user-pass.txt" >/dev/null
done

stamp() { date -u -d "$1" +%Y-%m-%dT%H:%M:%SZ; }
cat >"$ROOT/pass.toml" <<EOF
format = 1
id = "teapot-m4-vessel"
name = "teapot m4 vessel manual check"

[approval]
owner = "teapot tests (loopback only)"
reference = "bn-1eo8"
operator = "teapot tests"
valid_from = $(stamp '-1 hour')
valid_until = $(stamp '+1 day')
revoked = false

[[destination]]
label = "testbed"
address = "127.0.0.1"
protocol = "tcp"
ports = [$PORT]
EOF
chmod 600 "$ROOT/pass.toml"
tp proxy start --detach --listen 127.0.0.1:0 --pass "$ROOT/pass.toml" >/dev/null
tp scope add 127.0.0.1 >/dev/null

# alice browses: her home, her order, her invoice, the catalogue.
for path in /app/home /app/api/orders/1001 /app/api/invoices/1001 /app/api/catalog; do
    tp requests send GET "$ORIGIN$path" --session alice >/dev/null
done
tp authz compare 'path:/app/api/' --sessions bob,anon --wait >/dev/null
# The site map has the comparison's flows too once its follower caught up.
for _ in $(seq 100); do
    tp sitemap show --json | grep -q '"backlog":0' && break
    sleep 0.2
done
tp authz matrix --sessions alice,bob,anon >"$ROOT/matrix.txt"
grep -q 'orders' "$ROOT/matrix.txt" || fail "no IDOR row in the matrix"
# bob's So cell on the orders row: the diff command names its two flows.
read -r -a IDOR_DIFF < <(tp authz matrix --sessions alice,bob,anon --json |
    jq -r '.. | objects | select(.session? == "bob" and .mark? == "So") | .diff' |
    head -n 1 | awk '{print $4, $5}')
[ "${#IDOR_DIFF[@]}" = 2 ] || fail "no So cell for bob in the matrix JSON"
echo "IDOR cell: bob So, flows ${IDOR_DIFF[*]}"

# ---- the TUI ---------------------------------------------------------------------

N=0
# snap NAME [flow]: the screen now, into snaps/NN-NAME.txt; no secret value
# in it. With `flow` the screen shows stored flow content (the diff of two
# flows): a flow is shown whole to its owner (plan 6.6, the store is
# complete), so the `Cookie: sid=...` request header a session sent is drawn
# there. That is listed as shown-by-design and does not fail the run; a
# value anywhere else does (a session's own fields, the matrix, help, ...).
# STRICT=1 fails on both.
snap() {
    N=$((N + 1))
    local file kind=${2:-}
    file=$(printf '%s/%02d-%s.txt' "$SNAPS" "$N" "$1")
    vessel wait "$AGENT" --stable 400 -t 20 >/dev/null || true
    vessel snapshot "$AGENT" >"$file"
    # Every finding is listed; the run fails at the end if there is one.
    local i=0 v
    for v in "${VALUES[@]}"; do
        if grep -qF -- "$v" "$file"; then
            if [ "$kind" = flow ] && [ "${STRICT:-0}" != 1 ] &&
                [[ ${VALUE_NAMES[$i]} == *cookie ]] &&
                ! grep -F -- "$v" "$file" | grep -vqF "Cookie: sid=$v"; then
                echo "$(basename "$file"): ${VALUE_NAMES[$i]} in a stored Cookie header" \
                    >>"$ROOT/by-design.txt"
            else
                echo "$(basename "$file"): ${VALUE_NAMES[$i]} appears" >>"$ROOT/leaks.txt"
            fi
        fi
        i=$((i + 1))
    done
    LAST=$file
}
has() { grep -qF -- "$1" "$LAST" || fail "'$1' not in $LAST"; }
hasnt() { if grep -qF -- "$1" "$LAST"; then fail "'$1' in $LAST"; fi; }
# A pause after each key: an Esc with the next key straight after it is
# read by the terminal as one Alt chord (Esc then `q` arrives as Alt+q).
keys() {
    vessel send-keys "$AGENT" "$@" >/dev/null
    sleep 0.2
}
typed() { vessel send "$AGENT" "$1" >/dev/null; }
# down N: the selection N rows down.
down() { for _ in $(seq "$1"); do keys down; done; }

drive() {
    local cols=$1 rows=$2
    echo "== ${cols}x${rows}"
    vessel spawn --name "$AGENT" --label bn-1eo8 --cols "$cols" --rows "$rows" -- \
        bash -c "export HOME='$ROOT/home' XDG_RUNTIME_DIR='$RUN' XDG_DATA_HOME='$ROOT/data' \
            XDG_STATE_HOME='$ROOT/state' XDG_CONFIG_HOME='$ROOT/config'; \
            unset TEAPOT_PASS TEAPOT_FORMAT; stty cols $cols rows $rows; \
            exec '$BIN' --project '$ROOT/p'" >/dev/null
    SPAWNED=1
    vessel wait "$AGENT" --contains "Flows" -t 30 >/dev/null || fail "the TUI did not start"
    # vessel quirk: about a second after the spawn its pty is set to 166x68
    # whatever was asked (after the stty above). Resize again once the TUI
    # is up; the TUI follows SIGWINCH and redraws at the asked size. (Not
    # `--clear`: the snapshot is then blank until something else redraws.)
    # A resize to the size vessel already has blanks its screen and the TUI,
    # seeing no change, draws nothing new: so one column less first, then
    # the asked size, until the screen holds the header at that width.
    local tries=0 shot
    while :; do
        sleep 1.5
        vessel resize "$AGENT" --cols "$((cols - 1))" --rows "$rows" >/dev/null
        sleep 0.5
        vessel resize "$AGENT" --cols "$cols" --rows "$rows" >/dev/null
        sleep 1
        shot=$(vessel snapshot "$AGENT")
        if grep -qF "proxy :" <<<"$shot" &&
            [ "$(awk '{ if (length($0) > m) m = length($0) } END { print m }' <<<"$shot")" -le "$cols" ]; then
            break
        fi
        tries=$((tries + 1))
        [ "$tries" -lt 5 ] || fail "the TUI is not drawn at ${cols}x${rows}"
    done
    snap "${cols}x${rows}-flows"
    has "proxy :"
    has "/app/api/orders/1001"

    # Sitemap: the host and its first level.
    typed 3
    snap "${cols}x${rows}-sitemap"
    # (At 80 columns the host is cut: `http://127.0.0.1:4502…`.)
    has "http://127.0.0.1:"
    has "/app (4)"
    # Open /app, /api, /orders; select the IDOR endpoint; let the pane settle.
    sitemap_path "${cols}x${rows}"
    sleep 1
    snap "${cols}x${rows}-sitemap-node"
    has "flows of GET /app/api/orders"
    # Filter Flows by it.
    typed f
    snap "${cols}x${rows}-flows-filtered"
    has "shape:"
    has "/app/api/orders/1001"
    hasnt "/app/api/invoices/1001"

    # Sessions, then the matrix.
    typed 4
    snap "${cols}x${rows}-sessions"
    has "alice"
    has "bob"
    keys tab
    snap "${cols}x${rows}-matrix"
    has "GET /app/api/orders/{id}"
    has "!So"
    # Surprising rows first, in path order: the public catalogue, then the
    # IDOR order. The first column is alice, the reference of every row (bn-2ij6): her
    # cell on the orders row is `R`. bob is the next column.
    keys down
    snap "${cols}x${rows}-matrix-reference"
    has "alice on GET /app/api/orders/{id}"
    grep -qE '^Endpoint +alice +bob +anon' "$LAST" || fail "columns are not alice, bob, anon ($LAST)"
    grep -qE '^GET /app/api/orders/\{id\} +R +!So 200' "$LAST" || fail "no R !So on the orders row ($LAST)"
    keys right
    snap "${cols}x${rows}-matrix-cell"
    has "bob on GET /app/api/orders/{id}"
    # The two flows the CLI names for this cell (`teapot flows diff A B`),
    # first on the cell's line at both sizes (bn-2uew).
    A=${IDOR_DIFF[0]}
    B=${IDOR_DIFF[1]}
    has "Enter: diff #$A and #$B"
    keys enter
    snap "${cols}x${rows}-diff" flow
    has "Diff #$A and #$B"
    keys escape
    snap "${cols}x${rows}-diff-closed"
    hasnt "Diff #$A"
    keys tab
    snap "${cols}x${rows}-macros"
    has "Macros"
    typed '?'
    snap "${cols}x${rows}-help"
    has "Show the next panel"
    keys escape
    typed q
    vessel wait "$AGENT" --exited -t 20 >/dev/null || {
        snap "${cols}x${rows}-quit"
        fail "the TUI did not exit on q"
    }
    vessel kill "$AGENT" >/dev/null 2>&1 || true
    SPAWNED=0
}

# The tree's rows are known from the data: host, /app, then its children in
# path order. Each branch opened is checked by its label.
sitemap_path() {
    local size=$1
    keys down # /app
    keys right
    snap "$size-sitemap-app"
    has "▾ /app (4)"
    # /app's children: /api first.
    keys down
    keys right
    snap "$size-sitemap-api"
    has "▾ /api (3)"
    # /api's children in order: /catalog, /invoices, /orders.
    down 3
    keys right
    snap "$size-sitemap-orders"
    has "▾ /orders (1)"
    keys down # its endpoint
}

drive 80 24
drive 160 48
if [ -s "$ROOT/by-design.txt" ]; then
    echo "shown by design (stored flow content, plan 6.6):"
    sed 's/^/  /' "$ROOT/by-design.txt"
fi
if [ -s "$ROOT/leaks.txt" ]; then
    cat "$ROOT/leaks.txt" >&2
    fail "a cookie or password value in a snapshot (above)"
fi
echo "PASS: $N snapshots; no cookie or password value outside the stored flows' headers"
