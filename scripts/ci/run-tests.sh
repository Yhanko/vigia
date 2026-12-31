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
  # GitHub shows at most 10 of these for each step: 6 names, and then the message
  # of the first 4 failed tests. A long message keeps its end, where the output of
  # a command says why it failed.
  grep -E -- '--- FAIL|panic:|DATA RACE|(^|[[:space:]])FAIL[[:space:]]+[^[:space:]]+/' "$log" |
    head -6 | cut -c1-300 | sed 's/^/::error::/'
  # BuildKit puts "#12 3.456 " before each line. With -v the message comes before
  # the "--- FAIL" of its test; without it, after.
  sed -E 's/^#[0-9]+ [0-9.]+ //' "$log" | awk '
    function flush() {
      if (n == 0) return
      out = "::error::" head
      for (i = (n > 25 ? n - 24 : 2); i <= n; i++) out = out "%0A" substr(line[i], 1, 200)
      if (++shown <= 4) print out
      n = 0
    }
    /^=== RUN/ { verbose = 1 }
    /^ +[^ ]+_test\.go:[0-9]+: / {
      if (after) flush()
      gsub(/%/, "%25"); n = 1; head = substr($0, 1, 300); line[1] = $0; open = 1; next
    }
    open && /^        / { gsub(/%/, "%25"); line[++n] = $0; next }
    { open = 0 }
    /^ *--- FAIL/ { if (verbose || after) flush(); n = 0; after = !verbose; next }
    /^(--- |ok |FAIL)/ { if (after) flush(); n = 0; after = 0 }
    END { if (after) flush() }'
fi
exit "$status"
