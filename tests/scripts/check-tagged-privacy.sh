#!/usr/bin/env bash
# Exercise the actual workflow entry points against a throwaway tag tree.
set -euo pipefail
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tree="$tmp/tag tree"
git init -q --template= "$tree"
git -C "$tree" config user.name Fixture
git -C "$tree" config user.email fixture@example.invalid
export RECORD="$tmp/order"
printf '%s\n' '.PHONY: test privacy-scan pre-public-check' \
  'test: privacy-scan' $'\t@echo test >> "$$RECORD"' \
  'privacy-scan pre-public-check:' $'\t@echo $@ >> "$$RECORD"' \
  $'\t@echo unsafe-legacy-output; echo unsafe-legacy-error >&2' \
  $'\t@test "$@" != "$$FAIL_TARGET"' > "$tree/Makefile"
git -C "$tree" add Makefile
git -C "$tree" commit -qm clean
check=(bash tests/scripts/check-tagged-source.sh "$tree" v0.1.0 true)
build=(bash tests/scripts/build-tagged-release.sh "$tree" "$tmp/tools" v0.1.0 true)

private="synthetic-review-only"
file="sensitive-filename.txt"
run() {
  local expected="$1" status=0
  shift
  : > "$RECORD"
  "$@" > "$tmp/output" 2>&1 || status=$?
  if [[ "$status" != "$expected" ]] || grep -F -e "$private" -e "$file" -e unsafe-legacy "$tmp/output" >/dev/null; then
    echo "tagged privacy selftest: unexpected status or unredacted output" >&2
    exit 1
  fi
}
run 0 "${check[@]}"
printf '%s\n' test privacy-scan pre-public-check | cmp - "$RECORD"
run 1 env FAIL_TARGET=pre-public-check "${check[@]}"
grep -q 'diagnostics withheld' "$tmp/output"

printf '/%s/%s\n' Users "$private" > "$tree/$file"
git -C "$tree" add "$file"
run 1 "${check[@]}"
grep -q 'tracked text contains a personal path' "$tmp/output"
git -C "$tree" commit -qm synthetic
oid="$(git -C "$tree" rev-parse HEAD)"
git -C "$tree" rm -q "$file"
git -C "$tree" commit -qm removed
for mode in build check; do
  if [[ "$mode" == build ]]; then run 1 "${build[@]}"; else run 1 "${check[@]}"; fi
  grep -Fq "commit $oid has a privacy or credential pattern in its tree" "$tmp/output"
  [[ ! -s "$RECORD" && ! -e "$tmp/tools" ]]
done
echo "tagged privacy selftest: build and checks stop before legacy output, clean and failing controls passed"
