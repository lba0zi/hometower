#!/usr/bin/env bash
set -euo pipefail
pin="$(jq -er '.packageManager | sub("^pnpm@"; "")' web/package.json)"
section="$(sed -n '/^## 1\. Check the toolchain/,/^## 2\./p' docs/quickstart.md)"
grep -F '    (cd web && pnpm --version)' <<< "$section" | grep -F "$pin" >/dev/null
grep -Eq '^    jq --version[[:blank:]]+.*make test' <<< "$section"
echo "quickstart: web pnpm $pin and jq checks documented"
