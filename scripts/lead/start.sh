#!/bin/sh
# start.sh <bone>... : claim, create workspace from main, copy the build seed into it, mark doing
here=$(cd "$(dirname "$0")" && pwd) || exit 1
root=${TEAPOT_ROOT:-$(cd "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)}
cd "$root" || exit 1
agent=${AGENT:-teapot-gyf0rt}
for b in "$@"; do
  rite claims stake --agent "$agent" "bone://teapot/$b" -m "$b" >/dev/null 2>&1
  maw ws create "$b" --from main 2>&1 | grep -E -i 'error|exists'
  # a warm target (scripts/seed.sh): the first build reuses every dependency; no seed, no copy
  [ -d ".maw/workspaces/$b" ] && "$root/scripts/seed.sh" into ".maw/workspaces/$b" 2>&1 | head -3
  bn do "$b" 2>&1 | tail -1
done
