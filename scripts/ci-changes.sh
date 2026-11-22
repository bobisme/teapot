#!/bin/bash
# ci-changes.sh : decide whether a CI run must build and test (bn-31ks).
#
# Prints `code=true` or `code=false` to $GITHUB_OUTPUT (or stdout). `false` only
# when ALL of these hold:
#   - the event is a push, and this is the run's first attempt (a re-run tests);
#   - this workflow has a successful push run on this branch, and its commit is
#     an ancestor of this one;
#   - every file that differs between that commit and this one is under .bones/.
# Anything else, including any error, says `true`. The diff covers every commit
# since the last green run, so a push that carries a code commit and a bones
# commit, or a bones push after a failed code push, runs everything.
#
# Needs: a checkout with full history (fetch-depth: 0) and GH_TOKEN for `gh`.
set -u

out() {
  echo "code=$1"
  echo "why: $2" >&2
  if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "code=$1" >> "$GITHUB_OUTPUT"; fi
  exit 0
}

[ "${GITHUB_EVENT_NAME:-}" = push ] || out true "event ${GITHUB_EVENT_NAME:-none} is not a push"
[ "${GITHUB_RUN_ATTEMPT:-1}" = 1 ] || out true "a re-run (attempt ${GITHUB_RUN_ATTEMPT}) tests again"

base=$(gh run list --workflow "${CI_WORKFLOW:-ci.yml}" --branch "${GITHUB_REF_NAME:-}" \
  --event push --status success --limit 1 --json headSha --jq '.[0].headSha // ""' 2>/dev/null) \
  || out true "could not ask for the last green run"
[ -n "$base" ] || out true "no green run on this branch yet"
git cat-file -e "$base^{commit}" 2>/dev/null || out true "last green commit $base is not in this history"
git merge-base --is-ancestor "$base" HEAD 2>/dev/null || out true "last green commit $base is not an ancestor"

changed=$(git diff --name-only "$base" HEAD) || out true "git diff failed"
[ -n "$changed" ] || out true "no file changed since $base (the same commit again)"
other=$(printf '%s\n' "$changed" | grep -v '^\.bones/' | head -5)
[ -z "$other" ] || out true "since $base, changed outside .bones/: $(echo $other)"
out false "since green $base only .bones/ changed"
