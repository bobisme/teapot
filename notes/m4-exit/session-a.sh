#!/usr/bin/env bash
# M4 exit, session A (bn-2bre): the real TUI in a vessel pty at 160x48 on the
# world of notes/m4-exit/world.sh (run that first; teardown.sh after).
#
#   notes/m4-exit/session-a.sh SCREENS_DIR
#
# The TUI attaches to the world's detached engine. Traffic a person would make
# in a browser (the logins, the checkout) is sent out of band with curl through
# the proxy, as in the M2 exit. Everything else is typed into the TUI.
#
# Confirmations (the user's rule): no question is answered in the pty, not a
# typed phrase and not a yes/no key. A step that asks is taken up to its dialog,
# the dialog is snapshotted (it must say what will happen) and CANCELLED (Esc);
# the action is then run through the CLI with its non-interactive --yes, and the
# TUI reads the result. Those steps print "LEFT FOR A PERSON:" lines.
#
# Screens are text snapshots, NN-name.txt, trailing spaces trimmed. Every screen
# is searched for the sessions' cookie values and the users' passwords at the
# end; the diff overlay's stored Cookie headers are shown by design (plan 6.6)
# and listed apart.

set -euo pipefail

WS=$(cd "$(dirname "$0")/../.." && pwd)
ROOT="$WS/target/scratch/${M4X_WORLD:-m4-exit}"
OUT=${1:?usage: session-a.sh SCREENS_DIR}
[ -f "$ROOT/env.sh" ] || { echo "no world: run notes/m4-exit/world.sh" >&2; exit 2; }
# shellcheck disable=SC1091
source "$ROOT/env.sh"
mkdir -p "$OUT"
AGENT="bn2bre-a-$$"
N=0
SPAWNED=0
cleanup() { [ "$SPAWNED" = 1 ] && vessel kill "$AGENT" >/dev/null 2>&1 || true; }
trap cleanup EXIT

tp() { "$T" "$@" --project "$R/p"; }
snap() { # snap NAME: the screen now, into OUT/NN-NAME.txt
    N=$((N + 1))
    LAST=$(printf '%s/%02d-%s.txt' "$OUT" "$N" "$1")
    vessel wait "$AGENT" --stable 400 -t 20 >/dev/null 2>&1 || true
    vessel snapshot "$AGENT" | sed 's/[[:space:]]*$//' >"$LAST"
    echo "== $(basename "$LAST")"
    grep -v '^[[:space:]│]*$' "$LAST" | head -n 60
}
# A pause after each key: Esc straight before a letter is read as Alt+letter.
keys() { vessel send-keys "$AGENT" "$@" >/dev/null; sleep 0.3; }
typed() { vessel send "$AGENT" "$1" >/dev/null; sleep 0.3; }
cmdline() { # cmdline TEXT: run TEXT on the TUI's command line
    typed ':'
    typed "$1"
    keys enter
    sleep 1
}
panel() { # panel TEXT: Tab through the Sessions view's panels until TEXT shows
    local i
    for i in 1 2 3 4; do
        vessel snapshot "$AGENT" | grep -qF "$1" && return 0
        keys tab
        sleep 0.5
    done
    echo "panel: '$1' not found" >&2
}
counters() { curl -s "$O/app/_counters" | jq -c ".counters | {$1}"; }
left_for_person() { echo "LEFT FOR A PERSON: $*" | tee -a "$OUT/left-for-a-person.txt"; }
login() { # login USER: a login through the proxy, as a browser would send it
    local jar="$R/files/$1.jar" tok
    tok=$(curl -s -x "$PROXY" -c "$jar" -b "$jar" "$O/app/login" |
        sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -n 1)
    curl -s -x "$PROXY" -c "$jar" -b "$jar" -o /dev/null -w "login $1: %{http_code}\n" \
        -X POST "$O/app/login" --data-urlencode "username=$1" \
        --data-urlencode "password=$1-pass-1" --data-urlencode "csrf_token=$tok" \
        --data-urlencode next=/app/account
}

echo "counters at the start: $(counters 'orders_placed, act_drop, act_drop_get, spa_offscope_hits, spa_delete_account, account_delete, logout')"
echo "off-scope peer at the start: $(cat "$R/offscope-count.txt")"

# ---- A0 start ---------------------------------------------------------------------
vessel spawn --name "$AGENT" --label bn-2bre --cols 160 --rows 48 -- \
    bash -c "source '$R/env.sh'; unset NO_COLOR; export TERM=xterm-256color; \
        stty cols 160 rows 48; exec '$T' --project '$R/p'" >/dev/null
SPAWNED=1
vessel wait "$AGENT" --contains Flows -t 30 >/dev/null
# vessel sets its pty to another size about a second after the spawn: resize to
# one column less and back, so the TUI sees a change and redraws at 160x48.
sleep 1.5
vessel resize "$AGENT" --cols 159 --rows 48 >/dev/null
sleep 0.5
vessel resize "$AGENT" --cols 160 --rows 48 >/dev/null
sleep 1
snap start

# ---- A1 capture the logins (traffic out of band, capture in the TUI) -------------
# `--wait` takes the next login the proxy sees, never `--from @last` (bn-y9m6:
# on 8829a42b `@last` right after a login took the login before it).
for user in alice bob; do
    cmdline "sessions capture $user --wait --timeout 120"
    sleep 1
    login "$user"
    sleep 2
    snap "capture-$user"
    keys escape
done
vessel send "$AGENT" 4 >/dev/null
sleep 1
snap sessions
# alice the project default (u on her row, the first): the header says
# session: alice.
typed u
snap sessions-use-alice

# ---- A2 the crawls, from the palette ----------------------------------------------
keys ctrl+p
typed 'crawl start'
snap palette-crawl
keys enter
typed " $O/app/account --mode http --max-requests 200"
keys enter
sleep 2
snap crawl-http-started
keys escape
keys ctrl+p
typed 'crawl start'
keys enter
# No --mode: the seed page is a JavaScript shell, so the guess picks browser.
typed " $O/app/spa --max-actions 200"
keys enter
sleep 3
snap crawl-browser-started
keys escape
sleep 2
snap header-during-crawl # session: alice  jobs: 1
for _ in $(seq 120); do
    state=$(tp crawl status --json | jq -r '.crawl.state')
    [ "$state" = running ] || [ "$state" = ending ] || break
    sleep 3
done
echo "browser crawl: $state; off-scope peer: $(cat "$R/offscope-count.txt")"
tp crawl status --json | jq -c '.crawl | {job, state, units, refused_total, refused: .browser.refused, mode_guess: .mode_guess.mode}'
snap after-crawl

# ---- A3 the Sitemap view ------------------------------------------------------------
vessel send "$AGENT" 3 >/dev/null
sleep 1
snap sitemap
keys down
keys right # /app
snap sitemap-app
# ---- A4 alice's API traffic (the TUI's command line), then the Sitemap again ---------
for path in /app/api/orders/1001 /app/api/invoices/1001 /app/api/catalog /app/api/me; do
    cmdline "requests send GET $O$path --session alice"
    keys escape
done
sleep 2
snap sitemap-after-api

# ---- A5 compare from the Sessions view: counted, asked, cancelled; run by the CLI ----
vessel send "$AGENT" 1 >/dev/null
typed f
snap flows-filter-open
keys ctrl+u
typed 'path:/app/api/'
keys enter
snap flows-filtered
vessel send "$AGENT" 4 >/dev/null
sleep 1
typed a
snap compare-choose
# Every session starts ticked (alice, bob, anon): untick alice, the reference.
keys space
snap compare-chosen
keys enter
sleep 2
snap compare-asks
keys escape
left_for_person "authz compare from the Sessions view (dialog $(basename "$LAST")); run as: teapot authz compare 'path:/app/api/' --sessions bob,anon --wait"
# The compare for the record: reference alice (her flows, the browser
# crawl's included), no --reference.
tp authz compare 'path:/app/api/' --sessions bob,anon --wait --json | tee "$OUT/compare-alice.json" |
    jq -r '.comparison | .summary, (.rows[] | [.path, .reference, .session, .class, (.status|tostring), (.surprise // "-"), (.reason // .note // "-")] | @tsv)'
keys ctrl+r
panel 'Authorization matrix'
snap matrix
# Row 2 is the IDOR row (surprising rows sort first: catalog, orders); one
# step right from the reference column is bob's cell.
keys down
keys right
snap matrix-cell
keys enter
sleep 1
snap matrix-diff
keys escape
# The second step for the record: the reverse direction on bob's order
# (reference bob); each cell names its own reference.
tp requests send GET "$O/app/api/orders/1003" --session bob --json | jq -c '.sent | {flow, status}'
tp authz compare 'path:/app/api/orders/' --sessions alice,anon --wait --json | tee "$OUT/compare-bob.json" |
    jq -r '.comparison | .summary, (.rows[] | [.path, .reference, .session, .class, (.status|tostring), (.surprise // "-"), (.reason // .note // "-")] | @tsv)'
tp authz matrix 'path:/app/api/' --sessions alice,bob,anon --json | tee "$OUT/matrix.json" |
    jq -r '.matrix.rows[] | [.path, .reference, (.cells[] | "\(.session)=\(.mark)@\(.reference // "-")")] | @tsv'
keys ctrl+r
sleep 1
snap matrix-both-directions
keys down
keys right
snap matrix-cell-bob-reference # bob's cell on the orders row: now the reference

# ---- A6 the checkout macro ------------------------------------------------------------
cmdline "macros record checkout --session alice"
snap macros-record
keys escape
# The checkout, as a browser would send it (out of band, through the proxy).
J="$R/files/alice.jar"
page=$(curl -s -x "$PROXY" -b "$J" -c "$J" "$O/app/checkout")
csrf=$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' <<<"$page")
chk=$(sed -n 's/.*name="checkout_token" value="\([^"]*\)".*/\1/p' <<<"$page")
resp=$(curl -s -x "$PROXY" -b "$J" -c "$J" -D "$R/files/basket.head" -H "X-CSRF-Token: $csrf" \
    -H 'Content-Type: application/json' \
    --data "{\"item\":\"teapot\",\"qty\":2,\"checkout_token\":\"$chk\"}" "$O/app/api/basket")
csrf2=$(sed -n 's/^[Xx]-[Cc][Ss][Rr][Ff]-[Tt]oken: *\([^[:space:]]*\).*/\1/p' "$R/files/basket.head")
curl -s -x "$PROXY" -b "$J" -c "$J" -H "X-CSRF-Token: $csrf2" \
    -H "X-Checkout-Token: $(jq -r .checkout_token <<<"$resp")" -H 'Content-Type: application/json' \
    --data "{\"basket_id\":\"$(jq -r .basket_id <<<"$resp")\"}" "$O/app/checkout/confirm"
echo
sleep 1
cmdline "macros stop"
snap macros-stop
# bn-wg0a: the overlay's Enter must be the check, not a new recording
echo "macros stop overlay: $(grep -o 'Enter :[^│]*' "$LAST" | head -1 | sed 's/  *Esc close.*//')"
keys escape
echo "after the recorded checkout: $(counters orders_placed)"
vessel send "$AGENT" 4 >/dev/null
sleep 0.5
keys ctrl+r
panel 'Steps  Status' # the Macros panel; checkout is its first row
snap macros-panel
typed r
snap macro-run-asks
keys escape
left_for_person "macros run from the Macros panel (dialog $(basename "$LAST")); run as: teapot macros run checkout --session alice --yes (twice)"
for i in 1 2; do
    tp macros run checkout --session alice --yes --json | jq -c '.run | {outcome, steps: [.steps[] | .status]}'
    echo "after run $i: $(counters orders_placed)"
done
cmdline "macros verify checkout --session alice"
snap macro-verify-asks
keys escape
left_for_person "macros verify (dialog $(basename "$LAST")); run as: teapot macros verify checkout --session alice --yes"
tp macros verify checkout --session alice --yes --json | jq -c '.verify // . | {outcome, verified, runs}'
echo "after verify: $(counters orders_placed)"
keys ctrl+r
panel 'Steps  Status'
snap macros-verified

# ---- A7 the dropped connection ---------------------------------------------------------
echo "before act-drop: $(counters 'act_drop, act_drop_get')"
cmdline "requests send GET $O/app/api/act-drop"
sleep 1
snap act-drop
keys escape
echo "after act-drop: $(counters 'act_drop, act_drop_get')"
vessel send "$AGENT" 1 >/dev/null
sleep 1
snap flows-act-drop

# ---- A8 help, quit -------------------------------------------------------------------------
vessel send "$AGENT" 4 >/dev/null
typed '?'
snap help
keys escape
typed q
vessel wait "$AGENT" --exited -t 20 >/dev/null 2>&1 || snap quit
SPAWNED=0

# ---- the screens against the credential values ----------------------------------------------
: >"$OUT/values-found.txt"
for f in "$OUT"/*.txt; do
    case $f in */values-found.txt | */left-for-a-person.txt) continue ;; esac
    for v in alice-pass-1 bob-pass-1 admin-pass-1; do
        if grep -qF "$v" "$f"; then echo "$(basename "$f"): password $v" >>"$OUT/values-found.txt"; fi
    done
    { grep -oE 'sess-[0-9]{4}' "$f" || true; } | sort -u | while read -r v; do
        if grep -F "$v" "$f" | grep -vqE "Cookie: sid=$v"; then
            echo "$(basename "$f"): cookie value $v OUTSIDE a stored Cookie header" >>"$OUT/values-found.txt"
        else
            echo "$(basename "$f"): cookie value $v in a stored Cookie header (a flow's request or the diff overlay, as stored, by design)" >>"$OUT/values-found.txt"
        fi
    done
done
cat "$OUT/values-found.txt"
echo "off-scope peer at the end: $(cat "$R/offscope-count.txt")"
echo "counters at the end: $(counters 'orders_placed, act_drop, act_drop_get, spa_offscope_hits, spa_delete_account, account_delete, logout')"
tp pass show --json | jq -c '.pass.ceilings // .'
