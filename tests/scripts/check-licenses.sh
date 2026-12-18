#!/usr/bin/env bash
# Check the licenses of everything HomeTower ships or builds with, and check
# that NOTICE names the direct and the key third party components accurately.
#
# The license decision itself is made by tools/gen-sbom, which reads the real
# license of every component instead of trusting a hand written list. This
# script runs that gate and then cross-checks NOTICE against the same data.
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

fail() {
  echo "check-licenses: $1" >&2
  exit 1
}

echo "check-licenses: running the license gate"
go run ./tools/gen-sbom -check || fail "a dependency carries an unknown or incompatible license"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
go run ./tools/gen-sbom -list > "$tmp/components.tsv"

problems=0
unverified=0
tab="$(printf '	')"

# NOTICE must name every direct Go module and every frontend package that is
# shipped in the console bundle.
while IFS="$tab" read -r kind name version license scope direct; do
  [ -n "$kind" ] || continue
  case "$kind" in
    go) [ "$direct" = "true" ] || continue ;;
    npm) [ "$scope" = "required" ] || continue ;;
    *) continue ;;
  esac
  if ! grep -Fq "$name" NOTICE; then
    echo "check-licenses: NOTICE does not name the $kind component $name" >&2
    problems=$((problems + 1))
  fi
done < "$tmp/components.tsv"

# Every component NOTICE names must exist, and the license NOTICE states must
# be the license that was actually read.
awk '/^## Third-party software/{section=1} section && /^    [^ ]+ +[A-Za-z0-9.+-]+/ {print $1"	"$2}' NOTICE > "$tmp/notice.tsv"

while IFS="$tab" read -r name license; do
  [ -n "$name" ] || continue
  row="$(awk -F'	' -v n="$name" '$2==n {print; exit}' "$tmp/components.tsv")"
  if [ -z "$row" ]; then
    echo "check-licenses: NOTICE names $name, which is not a dependency of this project" >&2
    problems=$((problems + 1))
    continue
  fi
  detected="$(printf '%s' "$row" | cut -f4)"
  if [ "$detected" = "NOASSERTION" ]; then
    echo "check-licenses: the license of $name could not be read here, so its NOTICE entry is unverified"
    unverified=$((unverified + 1))
    continue
  fi
  if [ "$detected" != "$license" ]; then
    echo "check-licenses: NOTICE states $license for $name, but the license read from the package is $detected" >&2
    problems=$((problems + 1))
  fi
done < "$tmp/notice.tsv"

if [ "$problems" -ne 0 ]; then
  fail "$problems problem(s) found"
fi

echo "check-licenses: NOTICE matches the dependency data ($unverified entry(ies) could not be verified on this machine)"
