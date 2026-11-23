#!/bin/sh
# land.sh <bone> <message> : sync, check, merge, verify the merge landed, close
# one land at a time: a merge rebases sibling workspaces on disk, which breaks a check running in them
# (scripts/lead/README.md; run it from the trunk: scripts/lead/land.sh bn-xxxx "feat: ...")
here=$(cd "$(dirname "$0")" && pwd) || exit 1
locks=${TEAPOT_LOCK_DIR:-/tmp/claude-1000}
mkdir -p "$locks" || exit 1
[ "$LANDLOCK" = 1 ] || { LANDLOCK=1 exec flock "$locks/teapot-land.lock" env LANDLOCK=1 "$here/land.sh" "$@"; }
# The body is one brace group: sh parses all of it before it runs any of it, so the merge
# below may rewrite this file (it is in the trunk) while it runs.
{
root=${TEAPOT_ROOT:-$(cd "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir)/.." && pwd)}
cd "$root" || exit 1
b="$1"; msg="$2"
logs=${TEAPOT_LEAD_LOGS:-${XDG_CACHE_HOME:-$HOME/.cache}/teapot-lead/logs}
mkdir -p "$logs" || exit 1
log="$logs/land-$b.log"
before=$(git rev-parse HEAD)
maw ws sync "$b" 2>&1 | grep -i -E 'conflict|error|fail'
# maw's conflict headers must not reach main (files that already carry one on main are not this workspace's fault)
hdr_ws=$(cd ".maw/workspaces/$b" && grep -rlE '^// (base|side [^ ]+) blob: ' crates 2>/dev/null | sort)
hdr_main=$(grep -rlE '^// (base|side [^ ]+) blob: ' crates 2>/dev/null | sort)
hdr_new=$(printf '%s\n' "$hdr_ws" | grep -vxF "$hdr_main")
if [ -n "$hdr_new" ]; then echo "NOT SYNCED: conflict header lines left in $b:"; printf '%s\n' "$hdr_new" | head -5; exit 1; fi
# git-style conflict markers: in generated CLI snapshots they are regenerated here (both sides added rows); anywhere else the land stops
mk=$(cd ".maw/workspaces/$b" && grep -rlE '^(<<<<<<<|>>>>>>>) ' crates notes 2>/dev/null | sort)
if [ -n "$mk" ]; then
  other=$(printf '%s\n' "$mk" | grep -v '^crates/teapot/tests/cli/snapshots/.*\.snap$')
  if [ -n "$other" ]; then echo "NOT SYNCED: conflict markers left in $b:"; printf '%s\n' "$other" | head -5; exit 1; fi
  echo "regenerating conflicted snapshots in $b:"; printf '%s\n' "$mk"
  ( cd ".maw/workspaces/$b" && INSTA_UPDATE=always "$here/lock.sh" cargo test -p teapot --test cli ) >"$log.regen" 2>&1
  left=$(cd ".maw/workspaces/$b" && grep -rlE '^(<<<<<<<|>>>>>>>) ' crates/teapot/tests/cli/snapshots 2>/dev/null)
  if [ -n "$left" ]; then echo "REGENERATION left markers in $b:"; printf '%s\n' "$left" | head -5; tail -5 "$log.regen"; exit 1; fi
  ( cd ".maw/workspaces/$b" && git status --short | cut -c1-120 && git add crates/teapot/tests/cli/snapshots && git commit -q -m "$b: regenerate CLI snapshots after the sync

${LAND_COAUTHOR:-Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>}" )
fi
# the sync must have put the workspace on top of main: a dirty workspace refuses to sync and would be checked stale
if ! git -C ".maw/workspaces/$b" merge-base --is-ancestor "$(git rev-parse main)" HEAD; then echo "NOT SYNCED onto main: $b"; git -C ".maw/workspaces/$b" status --short | head -5; exit 1; fi
# docs only (the owner, 2026-11-21: "docs-only changes can skip the check"): every changed file must be
# documentation, read from the diff, never taken on the caller's word; anything else gets the full check
changed=$(git -C ".maw/workspaces/$b" diff --name-only main)
# Protected infra: a feature bone that silently changes CI, the justfile, the toolchain, deny.toml or
# scripts/ is almost always a stale workspace reverting another bone's work -- bn-89xq's merge reverted
# bn-15x6's whole CI split this way (2026-11-22), losing scripts/ci-changes.sh and the 8-thread profile
# with no conflict. Stop unless the lead lands an infra bone on purpose with ALLOW_INFRA=1. Deletions show
# in --name-only too, so a dropped file in these paths is caught here as well.
if [ "$ALLOW_INFRA" != 1 ]; then
  prot=$(printf '%s\n' "$changed" | grep -E '^(\.github/|\.config/|scripts/|justfile$|rust-toolchain(\.toml)?$|deny\.toml$)' || true)
  if [ -n "$prot" ]; then
    echo "REFUSING $b: it changes protected infra files (set ALLOW_INFRA=1 if this is intended):"
    printf '%s\n' "$prot" | head
    exit 1
  fi
fi
# notes/plan.md is NOT docs-only: crates/teapot/tests/cli/m3_exit.rs reads its 8.1 Lua block at test time
notdocs=$(printf '%s\n' "$changed" | grep -vE '^(README\.md|AGENTS\.md|notes/.*|docs/.*|[^/]*\.md)$' | grep -v '^$'; printf '%s\n' "$changed" | grep -xF 'notes/plan.md')
# already checked (the owner, 2026-11-21: fix "extraneous verification"): `just check` (scripts/check.sh)
# leaves target/.check-ok with the tree it passed on; if the tree about to be merged is that tree, and
# nothing is uncommitted, a second run of the same check on the same files proves nothing. Any sync that
# changed the tree, any later edit, or a missing stamp gets the full check.
stamp=$(cat ".maw/workspaces/$b/target/.check-ok" 2>/dev/null)
tree=$(git -C ".maw/workspaces/$b" rev-parse 'HEAD^{tree}' 2>/dev/null)
dirty=$(git -C ".maw/workspaces/$b" status --porcelain | head -1)
how="just check re-run after sync"
if [ -n "$changed" ] && [ -z "$notdocs" ]; then
  how="docs only, no check"
  echo "docs only, check skipped: $(printf '%s' "$changed" | tr '\n' ' ')"
elif [ -n "$stamp" ] && [ "$stamp" = "$tree" ] && [ -z "$dirty" ]; then
  how="just check passed on this exact tree in the workspace"
  echo "already checked at tree $tree, check skipped"
elif ! ( cd ".maw/workspaces/$b" && "$here/lock.sh" just check ) >"$log" 2>&1; then
  echo "CHECK FAILED for $b"; tail -20 "$log"; exit 1
fi
maw ws merge "$b" --into default --destroy --no-auto-rebase --message "$msg" 2>&1 | grep -E '^\[OK\]|rror|onflict'
after=$(git rev-parse HEAD)
# the merge commit itself must be on main: HEAD moving is not proof (a bones commit can move it)
if [ "$before" = "$after" ] || ! git log --format=%s "$before..HEAD" | grep -qF "$msg"; then echo "MERGE DID NOT LAND for $b"; exit 1; fi
git log --oneline -1
bn done "$b" --reason "Merged $(git rev-parse --short HEAD); reviewed by lead, $how." | tail -1
exit
}
