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

# Include loopback tests. Archive checks run separately under make test and
# release-check and would otherwise require prebuilt binaries here. Go emits one set of blocks per
# test binary, so union identical file/range entries before counting statements.
pattern=$(IFS=,; echo "${packages[*]}")
"${GO:-go}" test -count=1 -skip '^TestRelease' -covermode=set -coverpkg="$pattern" \
  -coverprofile=tests/.tmp/core-raw.out "${packages[@]}" ./tests/acceptance
awk 'NR==1 { print; next }
  { count[$1]=$2; if ($3) hit[$1]=1 }
  END { for (block in count) print block, count[block], hit[block]+0 }
' tests/.tmp/core-raw.out > tests/.tmp/core-coverage.out
awk 'NR>1 {
  n=split($1,path,"/"); package=path[n-1]
  total[package]+=$2; covered[package]+=$2*$3
}
END { for (package in total)
  printf "ok github.com/lba0zi/hometower/internal/%s combined coverage: %.1f%% of statements\n", package, 100*covered[package]/total[package]
}' tests/.tmp/core-coverage.out | sort | tee "$report"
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
