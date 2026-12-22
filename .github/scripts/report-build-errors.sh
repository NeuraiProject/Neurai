#!/usr/bin/env bash
# Surface compiler and dependency errors in the Actions check summary.
set -uo pipefail
log=$(mktemp) || exit 1
trap 'rm -f "$log"' EXIT

"$@" 2>&1 | tee "$log"
status=$?
if (( status != 0 )); then
    pattern='(^curl:|: (fatal )?error:|^error|^FAILED:|: FAILED|^CMake Error|undefined reference|^make(\[[0-9]+\])?: \*\*\*|No space left|No such file|not found|^FAIL:|^ninja: error)'
    # Keep the first cause and final target, limiting the amount of output.
    {
        grep -E '^(Fetching|Extracting|Configuring|Building|Staging) ' "$log" | tail -1
        grep -Ei "$pattern" "$log" | awk 'NR <= 5 {print} END {if (NR > 5) print}'
    } |
    while IFS= read -r line; do
        line=${line:0:480}
        line=${line//%/%25}
        printf '::error::%s\n' "${line//$'\r'/%0D}"
    done
fi
exit "$status"
