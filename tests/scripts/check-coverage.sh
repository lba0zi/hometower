#!/usr/bin/env bash
# Check per-package statement coverage and keep a report under tests/.tmp.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

baseline=tests/coverage-baseline.tsv
packages=()
while read -r package threshold; do
  packages+=("./internal/$package")
done < "$baseline"
mkdir -p tests/.tmp
report=tests/.tmp/core-coverage.txt

"${GO:-go}" test -count=1 -coverprofile=tests/.tmp/core-coverage.out "${packages[@]}" | tee "$report"
awk '
  NR == FNR { floor[$1] = $2; next }
  $1 == "ok" && $4 == "coverage:" {
    n = split($2, path, "/")
    package = path[n]
    actual[package] = $5 + 0
  }
  END {
    for (package in floor) {
      if (!(package in actual) || actual[package] < floor[package]) {
        printf "coverage: %s is below %s%% (observed %s%%)\n", package, floor[package],
          (package in actual ? actual[package] : "missing") > "/dev/stderr"
        failed = 1
      }
    }
    exit failed
  }
' "$baseline" "$report"
