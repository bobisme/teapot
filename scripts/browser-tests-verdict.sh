#!/usr/bin/env bash
# bn-2g45: the result of a `just browser-tests` run, read from nextest's JUnit
# report and its exit status, never from nextest's human text (a CI runner colours
# that text, and a count that matched plain text read 0 passed from a run of 14).
#
#   browser-tests-verdict.sh <junit.xml> <nextest-exit-status> [<cannot-run-here line>...]
#
# Prints the summary table (one row per test, then the "cannot run here" lines
# and the counts) and exits:
#   0  every matched test passed, and nothing cannot run here (or
#      BROWSER_TESTS_ALLOW_UNSUPPORTED=1 accepts that)
#   1  a test failed, or nextest failed; no test matched (the name rule and the
#      tests have drifted apart); the JUnit report is missing or unreadable;
#      or a test cannot run here and that is not accepted
# The "cannot run here" arguments are what scripts/browser-tests.sh left out of
# the run, each "<test>: <reason>". The rule is only named in the messages.
set -uo pipefail

RULE='real_chromium_'
junit=${1:?usage: browser-tests-verdict.sh <junit.xml> <nextest-exit-status> [<cannot run here>...]}
status=${2:?usage: browser-tests-verdict.sh <junit.xml> <nextest-exit-status> [<cannot run here>...]}
shift 2
unsupported=("$@")

echo
echo "=== browser-tests summary ==="
if [ ! -r "$junit" ] || ! grep -q '<testsuites ' "$junit"; then
    for u in "${unsupported[@]+"${unsupported[@]}"}"; do echo "  cannot run here: $u"; done
    echo "  (nextest exit $status; no readable JUnit report at $junit)"
    echo "browser-tests: FAIL: nextest left no JUnit report, so nothing can be counted (the run failed before any test, or the profile lost its junit setting; see above)" >&2
    exit 1
fi

# One row per test case: PASS, FAIL or SKIP, then the name. The JUnit file has the
# test cases as <testcase name="..."> ... </testcase>, a <failure> or <error> inside
# a failed one and a <skipped> inside a skipped one.
rows=$(awk '
    /<testcase / {
        name = $0; sub(/.*<testcase name="/, "", name); sub(/".*/, "", name)
        time = $0; if (match(time, /time="[0-9.]+"/)) time = substr(time, RSTART + 6, RLENGTH - 7); else time = "?"
        st = "PASS"
    }
    /<failure|<error|<flakyFailure|<rerunFailure/ { st = "FAIL" }
    /<skipped/ { st = "SKIP" }
    /<\/testcase>/ || (/<testcase / && /\/>[ \t]*$/) { printf "  %s [%8ss] %s\n", st, time, name }
' "$junit")
[ -n "$rows" ] && printf '%s\n' "$rows"

count() { printf '%s\n' "$rows" | grep -c "^  $1 " || true; }
passed=$(count PASS)
failed=$(count FAIL)
skipped=$(count SKIP)
matched=$((passed + failed + skipped))
# The report's own totals must agree with the rows (a format change must not pass silently).
total=$(grep -m1 '<testsuites ' "$junit" | sed -n 's/.* tests="\([0-9]*\)".*/\1/p')
if [ "${total:-x}" != "$matched" ]; then
    echo "  (the report says ${total:-no} tests, the rows hold $matched)"
    echo "browser-tests: FAIL: the JUnit report is not in the shape this script reads; fix scripts/browser-tests-verdict.sh" >&2
    exit 1
fi

for u in "${unsupported[@]+"${unsupported[@]}"}"; do
    echo "  cannot run here: $u"
done
echo "  (nextest exit $status; $matched ran, $passed passed, $failed failed, $skipped skipped; ${#unsupported[@]} cannot run here)"

if [ "$matched" -eq 0 ] && [ "$status" -eq 0 ]; then
    echo "browser-tests: FAIL: no test matched *$RULE*; the rule and the tests have drifted apart" >&2
    exit 1
fi
if [ "$status" -ne 0 ] || [ "$failed" -gt 0 ] || [ "$skipped" -gt 0 ]; then
    echo "browser-tests: FAIL: a test failed or did not run (see above; notes/browser-tests.md)" >&2
    exit 1
fi
if [ "${#unsupported[@]}" -gt 0 ]; then
    if [ "${BROWSER_TESTS_ALLOW_UNSUPPORTED:-}" = 1 ]; then
        echo "browser-tests: ok, but ${#unsupported[@]} test(s) cannot run here (BROWSER_TESTS_ALLOW_UNSUPPORTED=1)"
        exit 0
    fi
    echo "browser-tests: FAIL: ${#unsupported[@]} test(s) cannot run here; set BROWSER_TESTS_ALLOW_UNSUPPORTED=1 to accept that" >&2
    exit 1
fi
echo "browser-tests: ok"
