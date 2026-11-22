#!/usr/bin/env bash
# The `sessions capture --from @last` check of the M4 exit (bn-2bre, bn-y9m6):
# ROUNDS logins through the proxy, alternately alice and bob, each followed AT
# ONCE by `sessions capture <user><n> --from @last`; every capture must take
# the login just made (its POST's `username` is the user's).
#
#   M4X_WORLD=m4-exit-c notes/m4-exit/world.sh   # a world of its own
#   M4X_WORLD=m4-exit-c ROUNDS=20 notes/m4-exit/at-last.sh
#   M4X_WORLD=m4-exit-c notes/m4-exit/teardown.sh
#
# Prints one line per capture and a summary; exits 1 if any capture took
# another login. The jars are removed at the end.

set -uo pipefail

WS=$(cd "$(dirname "$0")/../.." && pwd)
ROOT="$WS/target/scratch/${M4X_WORLD:-m4-exit}"
ROUNDS=${ROUNDS:-20}
[ -f "$ROOT/env.sh" ] || { echo "no world at $ROOT: run notes/m4-exit/world.sh" >&2; exit 2; }
# shellcheck disable=SC1091
source "$ROOT/env.sh"
OUT="$ROOT/at-last"
mkdir -p "$OUT"
bad=0
for i in $(seq "$ROUNDS"); do
    if [ $((i % 2)) = 1 ]; then user=alice; else user=bob; fi
    jar="$OUT/$user-$i.jar"
    tok=$(curl -s -x "$PROXY" -c "$jar" -b "$jar" "$O/app/login" |
        sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -n 1)
    curl -s -x "$PROXY" -c "$jar" -b "$jar" -o /dev/null \
        -X POST "$O/app/login" --data-urlencode "username=$user" \
        --data-urlencode "password=$user-pass-1" --data-urlencode "csrf_token=$tok" \
        --data-urlencode next=/app/account
    "$T" sessions capture "$user$i" --from @last --json >"$OUT/capture-$i.json" 2>&1
    code=$?
    post=$(jq -r '[.capture.steps[]? | select(.method == "POST") | .flow] | last // empty' "$OUT/capture-$i.json")
    sent=-
    if [ -n "$post" ]; then
        sent=$("$T" flows show "$post" --json | grep -o 'username=[a-z]*' | head -n 1)
        sent=${sent#username=}
    fi
    ok=no
    [ "$code" = 0 ] && [ "$sent" = "$user" ] && ok=yes
    [ "$ok" = yes ] || bad=$((bad + 1))
    echo "round $i: capture $user$i exit $code, login flow ${post:--}, logged in as ${sent:--}: $ok"
done
rm -f "$OUT"/*.jar
echo "$((ROUNDS - bad)) of $ROUNDS captures took the login just made"
[ "$bad" = 0 ]
