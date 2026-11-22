#!/usr/bin/env bash
# The M4 audit (bn-2bre): every bone under the M4 goal bn-2ci, walked through
# the sub-goals; each done task or bug against
# `git log --format='%h %s' main | grep -c '(<bone>)'` (exactly one merge).
#
#   notes/m4-exit/audit.sh OUT_DIR
#
# Writes OUT_DIR/tree.tsv (every descendant), OUT_DIR/audit.md (the table of
# done bones: bone, kind, parent, title, merge), OUT_DIR/audit.txt (one line
# per bone: id kind state matches merge), and prints the bones that are not
# done or do not have exactly one match.

set -uo pipefail
OUT=${1:?usage: audit.sh OUT_DIR}
mkdir -p "$OUT"
REPO=$(cd "$(dirname "$0")/../.." && git rev-parse --show-toplevel)
# The bones are read at the repository root: a maw workspace's own copy of
# .bones/ can be behind.
ROOT=${REPO%%/.maw/workspaces/*}
cd "$ROOT" || exit 2
git -C "$REPO" log --format='%h %s' main >"$OUT/mainlog.txt"
: >"$OUT/tree.tsv"
walk() {
    bn list --parent "$1" --all-states --limit 1000 --json 2>/dev/null |
        jq -r '.items[] | [.id, .kind, .state, .title] | @tsv' |
        while IFS=$'\t' read -r id kind st title; do
            printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$kind" "$st" "$1" "$title" >>"$OUT/tree.tsv"
            [ "$kind" = goal ] && walk "$id"
        done
}
walk bn-2ci
: >"$OUT/audit.md"
: >"$OUT/audit.txt"
while IFS=$'\t' read -r id kind st parent title; do
    [ "$kind" = goal ] && continue
    n=$(grep -c "($id)" "$OUT/mainlog.txt")
    c=$(grep "($id)" "$OUT/mainlog.txt" | grep -v ' chore: bones' | head -n 1 | cut -d' ' -f1)
    echo "$id $kind $st $n ${c:--}" >>"$OUT/audit.txt"
    if [ "$st" = done ]; then
        printf '| %s | %s | %s | %s | `%s` |\n' "$id" "$kind" "$parent" "$title" "$c" >>"$OUT/audit.md"
    fi
done < <(sort -t$'\t' -k4,4 -k1,1 "$OUT/tree.tsv")
echo "done: $(grep -c ' done ' "$OUT/audit.txt")"
awk '$3 != "done" || $4 != 1' "$OUT/audit.txt"
