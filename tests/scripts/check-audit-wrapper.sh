#!/usr/bin/env bash
set -euo pipefail
scanner="$(cd "$(dirname "$0")" && pwd)/check-go-advisories.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export RECORD="$tmp/platforms"
printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' \
  '[[ "$*" == "install fixture@v1" ]]' 'cp "$STUB" "$GOBIN/govulncheck"' > "$tmp/go"
printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' \
  '[[ "$CGO_ENABLED" == 0 && "$*" == "-db https://advisories.example -scan=package ./..." ]]' \
  'printf "%s\\n" "$GOOS-$GOARCH" >> "$RECORD"' \
  'if [[ "$GOOS" == darwin ]]; then exit "${FAIL_DARWIN:-0}"; fi' > "$tmp/stub"
chmod +x "$tmp/go" "$tmp/stub"
export STUB="$tmp/stub" GO="$tmp/go" GOVULNDB=https://advisories.example
targets=(linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64 windows-arm64)

bash "$scanner" fixture@v1 "${targets[@]}"
printf '%s\n' "${targets[@]}" > "$tmp/expected"
cmp "$tmp/expected" "$RECORD"
for failure in 1 3; do
  status=0
  FAIL_DARWIN="$failure" bash "$scanner" fixture@v1 "${targets[@]}" > "$tmp/log" 2>&1 || status=$?
  [[ "$status" == "$failure" ]]
  grep -q "darwin-amd64 failed (status $failure)" "$tmp/log"
done
echo "dependency-audit selftest: all six targets and advisory/operational failure propagation passed"
