#!/usr/bin/env bash
# Run a native scanner against each target's package graph.
set -euo pipefail
tool="$1"
shift
scanner="$(mktemp -d)"
trap 'rm -rf "$scanner"' EXIT
env -u GOOS -u GOARCH GOBIN="$scanner" "${GO:-go}" install "$tool"
for platform; do
  echo "dependency-audit: $platform"
  if CGO_ENABLED=0 GOOS="${platform%-*}" GOARCH="${platform#*-}" \
    GOVULNDB="${GOVULNDB:-https://vuln.go.dev}" "$scanner/govulncheck" -scan=package ./...; then
    continue
  else
    status=$?
    echo "dependency-audit: $platform failed (status $status); publication must stop" >&2
    exit "$status"
  fi
done
