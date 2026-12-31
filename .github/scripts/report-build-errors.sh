#!/usr/bin/env bash
# Surface compiler and dependency errors in the Actions check summary.
set -uo pipefail
log=$(mktemp) || exit 1
trap 'rm -f "$log"' EXIT

"$@" 2>&1 | tee "$log"
status=$?
if (( status != 0 )); then
    pattern='(^curl:|: (fatal )?error:|^error|^FAILED:|: FAILED|^CMake Error|undefined reference|cannot find -l|^make(\[[0-9]+\])?: \*\*\*|No space left|: No such file|: (command )?not found|^FAIL:|^[0-9]+/[0-9]+ - .*failed|^ninja: error|^AssertionError|^Traceback|^.*: failed (PIE|NX|RELRO|DYNAMIC_BASE))'
    # A bare Python AssertionError omits both the test location and the failed assertion.
    pattern+='|^[[:space:]]+File ".*\.py", line [0-9]+|^[[:space:]]+assert[[:space:]]'
    # Keep the first cause and final target, limiting the amount of output.
    {
        grep -E '^(Fetching|Extracting|Configuring|Building|Staging) ' "$log" | tail -1
        grep -Ei "$pattern" "$log" | awk '!seen[$0]++' | awk 'NR <= 4 {print} {tail[NR % 4]=$0} END {for(i=NR-3; i<=NR; i++) if (i>4) print tail[i % 4]}'
    } |
    while IFS= read -r line; do
        line=${line:0:480}
        line=${line//%/%25}
        printf '::error::%s\n' "${line//$'\r'/%0D}"
    done
fi
exit "$status"
