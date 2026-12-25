#!/usr/bin/env bash
# ci-apt.sh (bn-w396d): install Ubuntu packages on a CI runner, whatever its
# mirror does. Usage: ci-apt.sh [apt-get install options] <package>...
#
# A runner's azure mirror once sent 47 MB at 22 kB/s: 36 minutes, and the job ran
# into its limit. apt has no limit on a slow transfer, only on a silent one. So the
# download has a limit in wall-clock time, and is tried again from Ubuntu's own
# mirror. Only the download is ever killed; what it got is kept for the next try.
set -euo pipefail

fetch() {
    sudo timeout --kill-after=10 "$1" \
        sh -c 'apt-get update && apt-get install -y --download-only "$@"' sh "${@:2}"
}

for limit in 180 300 600; do
    if fetch "$limit" "$@"; then
        exec sudo apt-get install -y "$@"
    fi
    echo "::warning::apt did not get the packages within $limit s; next from archive.ubuntu.com"
    for list in /etc/apt/apt-mirrors.txt /etc/apt/sources.list /etc/apt/sources.list.d/*; do
        [ ! -f "$list" ] ||
            sudo sed -i 's/azure\.archive\.ubuntu\.com/archive.ubuntu.com/g' "$list"
    done
done
echo "::error::apt could not get the packages: $*"
exit 1
