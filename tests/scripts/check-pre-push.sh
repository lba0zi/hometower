#!/usr/bin/env bash
set -euo pipefail
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
hook="$(cd "$(dirname "$0")/../.." && pwd)/.githooks/pre-push"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
repo="$tmp/repo"
git init -q --template= "$repo"
cd "$repo"
mkdir "$tmp/bin"
printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' '[[ "$*" == pre-push ]]' \
  'cat fixture >> "$RECORD"' 'git rev-parse HEAD >> "$RECORD"' \
  'if [[ "$(cat fixture)" == fail ]]; then exit 17; fi' > "$tmp/bin/make"
chmod +x "$tmp/bin/make"
export PATH="$tmp/bin:$PATH" RECORD="$tmp/record"
commit() {
  printf '%s\n' "$1" > fixture
  git add fixture
  git -c user.name=Fixture -c user.email=fixture@example.com commit -qm "$1"
}
commit first
first="$(git rev-parse HEAD)"
git -c user.name=Fixture -c user.email=fixture@example.com tag -am fixture v2.0.0
tag="$(git rev-parse v2.0.0)"
commit second
second="$(git rev-parse HEAD)"
commit fail
fail="$(git rev-parse HEAD)"
printf '%s\n' dirty > fixture
zero="${first//?/0}"
printf '%s\n' "refs/heads/first $first refs/heads/first $zero" \
  "refs/tags/v2.0.0 $tag refs/tags/v2.0.0 $zero" "HEAD $second refs/heads/second $zero" \
  "(delete) $zero refs/heads/deleted $first" | bash "$hook" origin fixture
printf '%s\n' first "$first" second "$second" > "$tmp/expected"
cmp "$tmp/expected" "$RECORD"
status=0
printf '%s\n' "HEAD $fail refs/heads/fail $zero" | bash "$hook" origin fixture || status=$?
[[ "$status" == 17 ]]
[[ "$(cat fixture)" == dirty && "$(git rev-parse HEAD)" == "$fail" ]]
[[ "$(git worktree list --porcelain | awk '/^worktree / {count++} END {print count}')" == 1 ]]
echo "pre-push selftest: detached commits, multiple refs, deduplication, deletion and failure propagation passed"
