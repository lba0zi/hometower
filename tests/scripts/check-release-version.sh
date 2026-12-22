#!/usr/bin/env bash
set -euo pipefail
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/release-version.sh"
(
  cd "$(dirname "$script")/../.."
  for released in docs/releases/*.md; do
    tag="${released##*/}"
    bash "$script" notes "${tag%.md}" >/dev/null
  done
)
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q --template=
git -c user.name=Fixture -c user.email=fixture@example.com commit -qm Fixture --allow-empty
first="$(git rev-parse HEAD)"
unset HOMETOWER_VERSION_INPUT
[[ "$(bash "$script" resolve)" == v0.0.0-dev ]]
[[ "$(HOMETOWER_VERSION_INPUT=v2.3.4-test.2 bash "$script" resolve)" == v2.3.4-test.2 ]]

refuses() {
  if "$@" > /dev/null 2>&1; then
    echo "release-version selftest: unexpected success" >&2
    exit 1
  fi
}

refuses env HOMETOWER_VERSION_INPUT= bash "$script" resolve
refuses env HOMETOWER_VERSION_INPUT=../../bad bash "$script" resolve
refuses bash "$script" tag $'v2.3.4\nextra'
refuses bash "$script" tag v0.0.0-dev
refuses bash "$script" tag v02.3.4
[[ "$(bash "$script" event-tag push v2.3.4 '')" == v2.3.4 ]]
[[ "$(bash "$script" event-tag workflow_dispatch main v2.3.4)" == v2.3.4 ]]
[[ "$(bash "$script" event-tag workflow_dispatch v2.3.3 v2.3.4)" == v2.3.4 ]]
refuses bash "$script" event-tag workflow_dispatch v2.3.3 ''
refuses env HOMETOWER_VERSION_INPUT=v2.3.5 bash "$script" publish v2.3.4
refuses env HOMETOWER_VERSION_INPUT=v2.3.4 bash "$script" publish v2.3.4

mkdir -p docs/releases
printf 'Previous notes\n' > docs/releases/v2.3.3.md
refuses bash "$script" notes v2.3.4
printf ' \t\n' > docs/releases/v2.3.4.md
refuses bash "$script" notes v2.3.4
printf '# HomeTower v2.3.3 — Earlier release\n\nEarlier notes.\n' > docs/releases/v2.3.4-rc.1.md
git -c user.name=Fixture -c user.email=fixture@example.com tag -am fixture v2.3.4-rc.1
refuses env HOMETOWER_VERSION_INPUT=v2.3.4-rc.1 bash "$script" publish v2.3.4-rc.1
printf '# HomeTower v2.3.4-rc.1 — Release candidate\n\nCandidate notes.\n' > docs/releases/v2.3.4-rc.1.md
[[ "$(HOMETOWER_VERSION_INPUT=v2.3.4-rc.1 bash "$script" publish v2.3.4-rc.1)" == docs/releases/v2.3.4-rc.1.md ]]
[[ "$(bash "$script" resolve)" == v2.3.4-rc.1 ]]
[[ "$(bash "$script" prerelease v2.3.4-rc.1)" == true ]]
[[ "$(bash "$script" prerelease v0.1.1)" == true ]]
[[ "$(bash "$script" prerelease v2.3.4)" == false ]]
refuses bash "$script" tag v2.3.4-rc.01
git tag v2.3.4 "$first"
refuses bash "$script" resolve
git -c user.name=Fixture -c user.email=fixture@example.com commit -qm New --allow-empty
refuses env HOMETOWER_VERSION_INPUT=v2.3.4-rc.1 bash "$script" publish v2.3.4-rc.1
printf '# HomeTower v2.3.4\n' > docs/releases/v2.3.4.md
refuses bash "$script" notes v2.3.4
printf '# HomeTower v2.3.4\n\nCurrent notes.\n' > docs/releases/v2.3.4.md
[[ "$(bash "$script" notes v2.3.4)" == docs/releases/v2.3.4.md ]]
for stale in \
  'hometower-v2.3.3-linux-amd64.tar.gz' \
  'hometower-v2.3.4-rc.1-windows-arm64.zip' \
  'hometower-v2.3.3-darwin-arm64' \
  'hometower-v2.3.3-sbom.cdx.json' \
  'bad-hometower-v2.3.4-windows-arm64.zip' \
  'hometower-v2.3.4-windows-arm64.tar.gz' \
  'hometower-v2.3.3-freebsd-amd64.tar.gz' \
  'hometower-v2.3.4-linux-riscv64.tar.gz' \
  'hometower-v2.3.4-darwin-arm64.zip' \
  'hometower-v2.3.4-sbom.cdx.json.bak' \
  '[Download](https://github.com/example/hometower/releases/download/v2.3.3/SHA256SUMS)' \
  '/releases/download/v2.3.3/hometower-v2.3.4-windows-arm64.zip' \
  '/releases/download/v2.3.4/hometower-v2.3.4-linux-arm64' \
  '/hometower/releases/download/v2.3.4/unknown.zip' \
  'make release VERSION=v2.3.3' \
  'make release VERSION=v2.3.4+metadata' \
  'make VERSION="v2.3.3-rc.2" release-check'; do
  printf '# HomeTower v2.3.4\n\n%s\n' "$stale" > docs/releases/v2.3.4.md
  refuses bash "$script" notes v2.3.4
done
printf '# HomeTower v2.3.4\n\nImproves [v2.3.3](v2.3.3.md).\n`make release VERSION=v2.3.4`\n' > docs/releases/v2.3.4.md
printf '`hometower-v2.3.4-linux-amd64.tar.gz` and `hometower-v2.3.4-sbom.cdx.json`.\n' >> docs/releases/v2.3.4.md
[[ "$(bash "$script" notes v2.3.4)" == docs/releases/v2.3.4.md ]]
printf 'cd hometower-v2.3.4-linux-amd64/\ncd .\\hometower-v2.3.4-windows-arm64\n' >> docs/releases/v2.3.4.md
printf '[Checksums](https://github.com/example/hometower/releases/download/v2.3.4/SHA256SUMS)\n' >> docs/releases/v2.3.4.md
[[ "$(bash "$script" notes v2.3.4)" == docs/releases/v2.3.4.md ]]
[[ "$(bash "$script" prerelease v0.1.42)" == true ]]
echo "release-version selftest: exact tags, notes titles and artifact/build versions, historical mentions and prerelease passed"
