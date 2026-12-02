#!/usr/bin/env bash
# Third-party validation of teapot's crawler, sessions, scanner and authz
# compare (bn-2n5z). The results are in docs/validation/third-party-2026-12.md.
#
# The script starts OWASP Juice Shop, DVWA and VAmPI in podman, bound to
# 127.0.0.1 only, and runs teapot against them as a tester would: scope,
# crawl, log in through the proxy, capture sessions, browse the main forms,
# scan (GET only, then every method), compare sessions and export findings.
# It sends attack payloads, but only to the containers it starts.
#
# It is not part of `just check`. It takes about 1.5 hours.
#
# Usage: scripts/third-party-validation.sh [all|juice|dvwa|vampi]...
# Needs: podman, curl, jq and a teapot binary.
# Environment:
#   TEAPOT  the teapot binary (default: target/release/teapot)
#   OUT     the output directory (default: target/third-party)
#   CHROME  a Chrome for Testing binary; without it the browser crawl is skipped
#   KEEP=1  leave the containers and the engines running at the end
set -euo pipefail

# Every request goes to 127.0.0.1. Direct ones must not reach an ambient
# proxy (they carry session cookies); intercepted ones name the teapot proxy
# with -x. NO_PROXY is cleared too: curl applies it to -x as well, so a
# NO_PROXY that names 127.0.0.1 would send the intercepted requests direct.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy NO_PROXY no_proxy
# A .curlrc can name a proxy too: every curl call in this script skips it.
# --disable only works as the first argument, so it is set here, once.
curl() { command curl --disable "$@"; }

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TEAPOT=${TEAPOT:-$ROOT/target/release/teapot}
OUT=${OUT:-$ROOT/target/third-party}
CHROME=${CHROME:-}
KEEP=${KEEP:-0}

# The images, pinned by digest (pulled 2026-12-01).
JUICE_IMAGE=docker.io/bkimminich/juice-shop@sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f
DVWA_IMAGE=docker.io/vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
VAMPI_IMAGE=docker.io/erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12

JUICE_PORT=${JUICE_PORT:-13000}
DVWA_PORT=${DVWA_PORT:-13080}
VAMPI_PORT=${VAMPI_PORT:-13050}

for tool in podman curl jq; do
  command -v "$tool" >/dev/null || { echo "needs $tool" >&2; exit 2; }
done
[[ -x $TEAPOT ]] || { echo "no teapot binary at $TEAPOT (cargo build --release -p teapot)" >&2; exit 2; }

# Rootless podman keeps its images and containers under the user's HOME and
# XDG directories: keep the user's values for podman only.
PODMAN_ENV=("HOME=$HOME")
PODMAN_UNSET=()
for v in XDG_RUNTIME_DIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME; do
  if [[ -n ${!v:-} ]]; then PODMAN_ENV+=("$v=${!v}"); else PODMAN_UNSET+=(-u "$v"); fi
done
pm() { env "${PODMAN_UNSET[@]}" "${PODMAN_ENV[@]}" podman "$@"; }

mkdir -p "$OUT/home"
# A separate home, so the run uses no config, CA or project of the user.
export HOME=$OUT/home
export XDG_CONFIG_HOME=$HOME/.config XDG_DATA_HOME=$HOME/.local/share
export XDG_STATE_HOME=$HOME/.local/state XDG_CACHE_HOME=$HOME/.cache
# The control socket path must stay under 107 bytes: keep the runtime
# directory short. It holds only sockets.
RUNTIME=$(mktemp -d /tmp/tpv.XXXXXX)
export XDG_RUNTIME_DIR=$RUNTIME
if [[ -n $CHROME ]]; then
  # The browser crawl finds a browser on PATH. browser.path in the project
  # config needs an approval at a terminal.
  mkdir -p "$OUT/bin"
  ln -sf "$CHROME" "$OUT/bin/chromium"
  export PATH=$OUT/bin:$PATH
fi

PROJECTS=()
# The IDs of the containers this run created; cleanup removes only these.
CONTAINERS=()
# Container names carry a per-run suffix, so the run never touches a
# container it did not create (an earlier KEEP=1 run, or the user's).
RUN_TAG=$$-$RANDOM

log() { printf '%s %s\n' "$(date +%T)" "$*" >&2; }

# fetch CURL-ARGS...: a request of the browse list; a failure is logged with
# its URL (the last argument), not fatal.
fetch() { curl "$@" || log "curl exit $? for ${*: -1}"; }

cleanup() {
  if [[ $KEEP == 1 ]]; then
    log "KEEP=1: containers ${CONTAINERS[*]:-none} and engines left running"
    return
  fi
  for p in "${PROJECTS[@]}"; do
    "$TEAPOT" --project "$p" proxy stop >/dev/null 2>&1 || true
  done
  for c in "${CONTAINERS[@]}"; do
    pm rm -f -- "$c" >/dev/null 2>&1 || true
  done
  rm -r -- "$RUNTIME" 2>/dev/null || true
}
trap cleanup EXIT

# tp runs teapot in the current app's project ($PROJ).
tp() { "$TEAPOT" --project "$PROJ" "$@"; }

# run NAME CMD...: runs a teapot command, keeps its JSON in $DIR/NAME.json and
# logs its wall time. A non-zero exit (3: an incomplete scan) is logged, not
# fatal.
run() {
  local name=$1
  shift
  local start=$SECONDS status=0
  tp "$@" --json >"$DIR/$name.json" 2>"$DIR/$name.err" || status=$?
  log "$name: exit $status, $((SECONDS - start)) s"
  printf '%s\t%s\t%s\n' "$name" "$status" "$((SECONDS - start))" >>"$DIR/times.tsv"
}

# start_container APP IMAGE HOSTPORT:PORT [PODMAN-RUN-ARGS...]: runs the image
# as tpv-APP-<run tag> and records its ID (from --cidfile, which podman
# writes when it creates the container, so a container that fails to start
# is still cleaned up). A name or port already in use fails the run; nothing
# is removed to make room.
start_container() {
  local name=tpv-$1-$RUN_TAG image=$2 port=$3 cid status=0
  shift 3
  cid=$RUNTIME/$name.cid
  pm pull -q "$image" >/dev/null
  pm run -d --cidfile "$cid" --name "$name" -p "127.0.0.1:$port" "$@" "$image" >/dev/null || status=$?
  if [[ -s $cid ]]; then CONTAINERS+=("$(<"$cid")"); fi
  if ((status != 0)); then
    log "$name: podman run failed (exit $status)"
    exit "$status"
  fi
  log "$name: container $(cut -c1-12 "$cid")"
}

wait_http() {
  local url=$1
  for _ in $(seq 1 120); do
    if curl -s -o /dev/null "$url"; then return 0; fi
    sleep 1
  done
  log "no answer from $url"
  return 1
}

# new_project APP: a fresh project and engine; sets PROJ, DIR and PX.
new_project() {
  DIR=$OUT/$1
  PROJ=$DIR/project
  if [[ -e $PROJ ]]; then
    echo "$PROJ exists: give a fresh OUT" >&2
    exit 2
  fi
  mkdir -p "$PROJ"
  : >"$DIR/times.tsv"
  tp projects init >/dev/null
  PROJECTS+=("$PROJ")
  tp proxy start -d --no-enforce --listen 127.0.0.1:0 >/dev/null
  PX=http://$(tp proxy status --json | jq -r '.proxy.engine.listener')
  log "$1: engine at $PX"
}

# newest_flow FILTER: the id of the newest flow that matches.
newest_flow() { tp flows list "$1" -n 1 --json | jq -r '.flows[0].id'; }

# ---------------------------------------------------------------------------
# OWASP Juice Shop: an Angular SPA on a JSON API, SQLite, JWT bearer tokens.
# ---------------------------------------------------------------------------
juice() {
  local B=http://127.0.0.1:$JUICE_PORT
  start_container juice "$JUICE_IMAGE" "$JUICE_PORT:3000"
  wait_http "$B/"
  new_project juice
  tp scope add "127.0.0.1:$JUICE_PORT" >/dev/null
  run crawl-http crawl start "$B/" --mode http --max-requests 2000 --wait
  if [[ -n $CHROME ]]; then
    run crawl-browser crawl start "$B/" --mode browser --max-actions 400 --max-time 900 --wait
  fi

  # Log in through the proxy, then capture each login as a session.
  local user pass token=""
  for user in jim bender; do
    case $user in
      jim) pass=ncc-1701 ;;
      bender) pass='OhG0dPlease1nsertLiquor!' ;;
    esac
    local body
    body=$(curl -s -x "$PX" -H 'Content-Type: application/json' \
      --data-raw "{\"email\":\"$user@juice-sh.op\",\"password\":\"$pass\"}" "$B/rest/user/login")
    [[ $user == jim ]] && token=$(jq -r .authentication.token <<<"$body")
    tp sessions capture "$user" --from "$(newest_flow 'method:post path:/rest/user/login')" >/dev/null
    # The rule sessions check proposes (status:401) also matches a
    # validation 401 and pauses the session mid-crawl; key on the message
    # Juice Shop gives without a token.
    tp sessions set "$user" --logged-out "status:401 and res.body:\"reading 'data'\"" >/dev/null
  done
  run crawl-http-jim crawl start "$B/" --mode http --session jim --max-requests 2000 --wait

  # What a tester clicks through in the SPA, as jim (the SPA sends the
  # token as a bearer header and, for /profile, as a cookie).
  local u
  for u in "/rest/products/search?q=apple" /rest/basket/2 /api/Cards /api/Addresss \
    /rest/order-history /rest/wallet/balance /api/Feedbacks/1 /rest/products/1/reviews \
    /api/Products/1 /api/BasketItems /rest/user/whoami \
    "/rest/user/security-question?email=jim%40juice-sh.op" /rest/memories /api/Quantitys \
    /profile /ftp/ /ftp/acquisitions.md "/rest/track-order/5267-f9cd5882f54c75a3" \
    /api/Deliverys/1 /api/Users/2 /api/Recycles/1 /rest/deluxe-membership; do
    fetch -s -o /dev/null -x "$PX" -H "Authorization: Bearer $token" -b "token=$token" "$B$u"
  done
  local j=(-s -o /dev/null -x "$PX" -H "Authorization: Bearer $token" -H 'Content-Type: application/json')
  fetch "${j[@]}" -X PUT --data-raw '{"message":"tasty","author":"jim@juice-sh.op"}' "$B/rest/products/1/reviews"
  fetch "${j[@]}" --data-raw '{"country":"US","fullName":"Jim","mobileNum":5551234,"zipCode":"10001","streetAddress":"1 Main St","city":"NYC","state":"NY"}' "$B/api/Addresss"
  fetch "${j[@]}" --data-raw '{"ProductId":1,"BasketId":"2","quantity":1}' "$B/api/BasketItems"
  fetch -s -o /dev/null -x "$PX" -H "Authorization: Bearer $token" -b "token=$token" --data 'username=jimmy' "$B/profile"
  fetch -s -o /dev/null -x "$PX" -H 'Content-Type: application/json' \
    --data-raw '{"email":"nobody@juice-sh.op","password":"x"}' "$B/rest/user/login"

  # The API and the server-rendered pages; the SPA's fallback page and the
  # script bundles are left out (266 endpoints, at least 63,000 requests).
  # `not tag:scan*`: a scan selects the newest 4,000 flows before it drops
  # scan traffic, so a second scan without it finds nothing (see the report).
  # The reviews endpoint is left out: a probe marker there throws in a
  # MarsDB $where and kills the Node process.
  local f='not tag:scan* not tag:minimise not path:/rest/products/*/reviews (path:/rest/* or path:/api/* or path:/redirect or path:/ftp/* or path:/ftp or path:/profile or path:/.well-known/*)'
  run scan-get scan start "$f" --session jim --max-requests 60000 --max-time 3600 --wait --yes
  run scan-all scan start "$f" --methods all --session jim --max-requests 60000 --max-time 3600 --wait --yes
  run authz authz compare "$f" --reference jim --sessions bender,anon --wait
  run findings findings list --state all --ungrouped -n 1000
  tp findings export --state all -o "$DIR/findings-export.json" >/dev/null
}

# ---------------------------------------------------------------------------
# DVWA 1.10 at security level low: PHP pages, MySQL, a PHP session cookie.
# ---------------------------------------------------------------------------
dvwa_token() { curl -s -x "$PX" -c "$1" -b "$1" "$2" | grep -o "user_token' value='[0-9a-f]*" | grep -o '[0-9a-f]*$'; }

dvwa() {
  local B=http://127.0.0.1:$DVWA_PORT
  start_container dvwa "$DVWA_IMAGE" "$DVWA_PORT:80"
  wait_http "$B/login.php"
  new_project dvwa
  tp scope add "127.0.0.1:$DVWA_PORT" >/dev/null

  local admin=$DIR/admin.jar tok
  tok=$(dvwa_token "$admin" "$B/setup.php")
  fetch -s -o /dev/null -x "$PX" -c "$admin" -b "$admin" \
    -d "create_db=Create+%2F+Reset+Database&user_token=$tok" "$B/setup.php"

  # admin/password cannot be captured (capture-leak: the password is the
  # word "password", which is also the field name). Use two other users.
  local pair user pass jar
  for pair in gordonb:abc123 pablo:letmein; do
    user=${pair%%:*} pass=${pair#*:} jar=$DIR/$user.jar
    tok=$(dvwa_token "$jar" "$B/login.php")
    fetch -s -o /dev/null -x "$PX" -c "$jar" -b "$jar" \
      -d "username=$user&password=$pass&Login=Login&user_token=$tok" "$B/login.php"
    tp sessions capture "$user" --from "$(newest_flow 'method:post path:/login.php')" >/dev/null
    # The proposer reads no relative Location (login.php): set the rule.
    tp sessions set "$user" --logged-out 'status:3xx and res.header:location=login.php' >/dev/null
  done
  jar=$DIR/gordonb.jar

  run crawl-http crawl start "$B/index.php" --mode http --session gordonb --max-requests 1500 --wait
  # The crawl follows security.php?phpids=on (turns the PHPIDS filter on)
  # and submits the CSRF page's GET form (changes gordonb's password).
  # Undo both.
  fetch -s -o /dev/null -b "$jar" "$B/security.php?phpids=off"
  fetch -s -o /dev/null -b "$jar" "$B/vulnerabilities/csrf/?password_new=abc123&password_conf=abc123&Change=Change"

  # The modules with the values a tester types.
  local q=(-s -o /dev/null -x "$PX" -b "$jar")
  fetch "${q[@]}" "$B/vulnerabilities/sqli/?id=1&Submit=Submit"
  fetch "${q[@]}" "$B/vulnerabilities/sqli_blind/?id=1&Submit=Submit"
  fetch "${q[@]}" -d 'ip=127.0.0.1&Submit=Submit' "$B/vulnerabilities/exec/"
  fetch "${q[@]}" "$B/vulnerabilities/xss_r/?name=bob"
  fetch "${q[@]}" "$B/vulnerabilities/xss_d/?default=English"
  fetch "${q[@]}" -d 'txtName=bob&mtxMessage=hello&btnSign=Sign+Guestbook' "$B/vulnerabilities/xss_s/"
  fetch "${q[@]}" "$B/vulnerabilities/brute/?username=admin&password=wrong&Login=Login"
  fetch "${q[@]}" "$B/vulnerabilities/fi/?page=include.php"
  fetch "${q[@]}" -d 'include=https%3A%2F%2Fpastebin.com%2Fraw%2FR570EE00' "$B/vulnerabilities/csp/"
  fetch "${q[@]}" -X POST "$B/vulnerabilities/weak_id/"

  # Pages that change state when requested are left out of the scans.
  local f='not tag:scan* not tag:minimise not path:/security.php not path:/vulnerabilities/csrf not path:/ids_log.php not path:/setup.php not path:/logout.php not path:/login.php'
  run scan-get scan start "$f" --session gordonb --max-requests 30000 --max-time 3600 --wait --yes
  run scan-all scan start "$f" --methods all --session gordonb --max-requests 30000 --max-time 3600 --wait --yes
  run authz authz compare "$f" --reference gordonb --sessions pablo,anon --wait
  run findings findings list --state all --ungrouped -n 1000
  tp findings export --state all -o "$DIR/findings-export.json" >/dev/null
}

# ---------------------------------------------------------------------------
# VAmPI: a Flask JSON API with SQLite and JWT bearer tokens, no UI.
# ---------------------------------------------------------------------------
vampi() {
  local B=http://127.0.0.1:$VAMPI_PORT
  start_container vampi "$VAMPI_IMAGE" "$VAMPI_PORT:5000" -e vulnerable=1 -e tokentimetolive=3600
  wait_http "$B/"
  fetch -s -o /dev/null "$B/createdb"
  new_project vampi
  tp scope add "127.0.0.1:$VAMPI_PORT" >/dev/null

  local user token="" body
  for user in name1 name2; do
    body=$(curl -s -x "$PX" -H 'Content-Type: application/json' \
      --data-raw "{\"username\":\"$user\",\"password\":\"pass${user#name}\"}" "$B/users/v1/login")
    [[ $user == name1 ]] && token=$(jq -r .auth_token <<<"$body")
    tp sessions capture "$user" --from "$(newest_flow 'method:post path:/users/v1/login')" >/dev/null
    tp sessions check "$user" --url "$B/me" --save >/dev/null
  done

  # VAmPI has no links: the crawl finds only /. Browse the API as name1.
  local a=(-s -o /dev/null -x "$PX" -H "Authorization: Bearer $token")
  local u
  for u in / /users/v1 /users/v1/_debug /users/v1/name1 /books/v1 /me; do
    fetch "${a[@]}" "$B$u"
  done
  fetch "${a[@]}" -H 'Content-Type: application/json' --data-raw '{"book_title":"bookone","secret":"s3cret-one"}' "$B/books/v1"
  fetch "${a[@]}" "$B/books/v1/bookone"
  fetch "${a[@]}" -X PUT -H 'Content-Type: application/json' --data-raw '{"email":"name1@example.org"}' "$B/users/v1/name1/email"
  fetch "${a[@]}" -H 'Content-Type: application/json' --data-raw '{"username":"name3","password":"pass3","email":"n3@example.org"}' "$B/users/v1/register"

  run crawl-http crawl start "$B/" --mode http --session name1 --max-requests 500 --wait
  local f='not tag:scan* not tag:minimise not path:/users/v1/login'
  run scan-get scan start "$f" --session name1 --max-requests 30000 --max-time 1800 --wait --yes
  run scan-all scan start "$f" --methods all --session name1 --max-requests 30000 --max-time 1800 --wait --yes
  run authz authz compare "$f" --reference name1 --sessions name2,anon --wait
  run findings findings list --state all --ungrouped -n 1000
  tp findings export --state all -o "$DIR/findings-export.json" >/dev/null
}

summary() {
  local app
  for app in "$@"; do
    [[ -f $OUT/$app/findings-export.json ]] || continue
    echo "== $app"
    jq -r '.findings | group_by(.check)[] | "\(length)\t\(.[0].check)"' "$OUT/$app/findings-export.json"
    jq -r '"scan-get sent \(.scan.sent // "?")"' "$OUT/$app/scan-get.json" 2>/dev/null || true
    jq -r '"scan-all sent \(.scan.sent // "?")"' "$OUT/$app/scan-all.json" 2>/dev/null || true
  done
}

apps=("$@")
[[ ${#apps[@]} -eq 0 || ${apps[0]} == all ]] && apps=(juice dvwa vampi)
for app in "${apps[@]}"; do
  case $app in
    juice | dvwa | vampi) "$app" ;;
    *) echo "unknown app $app (all, juice, dvwa or vampi)" >&2; exit 1 ;;
  esac
done
summary "${apps[@]}"
