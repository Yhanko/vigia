#!/usr/bin/env bash
# Runs a test command and, when it fails, names the failed tests in the summary
# of the GitHub run, which can be read without opening the log.
#
#   run-tests.sh go test ./...
set -uo pipefail
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

"$@" 2>&1 | tee "$log"
status="${PIPESTATUS[0]}"
if [ "$status" -ne 0 ]; then
  # GitHub shows at most 10 of these for each step: the names, and then the last
  # messages before the first failure of a package.
  {
    grep -E -- '--- FAIL|panic:|DATA RACE|(^|[[:space:]])FAIL[[:space:]]+[^[:space:]]+/' "$log" | head -6
    grep -m1 -n -E -- '(^|[[:space:]])FAIL[[:space:]]+[^[:space:]]+/' "$log" | cut -d: -f1 |
      while read -r line; do head -n "$line" "$log" | grep -E '_test\.go:[0-9]+: ' | tail -4; done
  } | cut -c1-300 | sed 's/^/::error::/'
fi
exit "$status"
