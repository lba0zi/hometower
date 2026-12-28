#!/usr/bin/env bash
# Exercise the original v0.1.2 store on synthetic data, then open a copy
# through the current store. No installed data directory or keyring is used.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/old" "$tmp/data"
git archive d81a658d8a0ac970a7c6917886ae200581ac37c6 | tar -xf - -C "$tmp/old"
cp tests/fixtures/v012-seed.go.txt "$tmp/old/seed.go"
(cd "$tmp/old" && go run seed.go "$tmp/data")
mkdir "$tmp/backup" "$tmp/upgraded"
HT_ROLLBACK_DIR="$tmp" HT_UPGRADE_FIXTURE="$tmp/data" go test -count=1 -v ./internal/store -run '^TestV012ActualLedger$'
cp tests/fixtures/v012-rollback.go.txt "$tmp/old/rollback.go"
(cd "$tmp/old" && go run rollback.go "$tmp/upgraded" "$tmp/backup")
