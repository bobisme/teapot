# Sourced by the spike 5 scripts.
S5=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SCR="$S5/scratch"
S1="$S5/../s1/target/release"
PLAYPEN="$SCR/playpen-target/release/playpen"
HALLPASS="$SCR/hallpass-target/release/hallpass"
CHROME_BIN="$HOME/.cache/ms-playwright/chromium-1217/chrome-linux64/chrome"
CHROME="${CHROME:-$CHROME_BIN}"
