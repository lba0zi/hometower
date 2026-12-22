#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/release-assets.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dist="$tmp/dist"
state="$tmp/state"
mkdir "$dist"
export TAG=v2.3.4 TAG_SHA=2222222222222222222222222222222222222222
export PEELED_SHA=3333333333333333333333333333333333333333
export GITHUB_EVENT_NAME=workflow_dispatch GITHUB_SERVER_URL=https://github.com
export GITHUB_REPOSITORY=fixture/release GITHUB_REF=refs/heads/main
export GITHUB_SHA=1111111111111111111111111111111111111111
export GITHUB_WORKFLOW_REF="$GITHUB_REPOSITORY/.github/workflows/release.yml@$GITHUB_REF"
export GITHUB_WORKFLOW_SHA="$GITHUB_SHA" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=1

for platform in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
  printf 'archive %s\n' "$platform" > "$dist/hometower-$TAG-$platform.tar.gz"
done
for platform in windows-amd64 windows-arm64; do
  printf 'archive %s\n' "$platform" > "$dist/hometower-$TAG-$platform.zip"
done
printf '{}\n' > "$dist/hometower-$TAG-sbom.cdx.json"
(cd "$dist" && sha256sum hometower-* > SHA256SUMS)

# Simulate the verifier's interface with real checksums and harmless files.
verifier="$tmp/verify"
printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' \
  '[[ "$1" == -dist && "$3" == -version && "$4" == "$TAG" && "$5" == -commit && "$6" == "$PEELED_SHA" ]]' \
  '(cd "$2" && sha256sum --check --status SHA256SUMS)' 'printf "%s\n" "$2"/SHA256SUMS "$2"/hometower-*' > "$verifier"
chmod +x "$verifier"

bash "$script" prepare "$verifier" "$dist" "$state"
jq -e --arg workflow "$GITHUB_WORKFLOW_REF" --arg workflowSha "$GITHUB_WORKFLOW_SHA" \
  --arg source "refs/tags/$TAG" --arg commit "$PEELED_SHA" --arg tag "$TAG_SHA" '
    .buildDefinition as $b |
    $b.externalParameters.workflow == {ref: $workflow, sha: $workflowSha} and
    $b.externalParameters.source == {ref: $source, tagObject: $tag, commit: $commit} and
    $b.resolvedDependencies[0].digest.gitCommit == $workflowSha and
    $b.resolvedDependencies[1].digest == {gitCommit: $commit, gitTagObject: $tag} and
    $workflowSha != $commit and $tag != $commit
  ' "$state/provenance.json" >/dev/null
bash "$script" recheck "$verifier" "$dist" "$state" > "$tmp/upload"
mapfile -t upload < "$tmp/upload"
[[ "${#upload[@]}" == 8 ]]
(
  cd "$dist"
  sha256sum "${upload[@]##*/}" | sort > "$tmp/upload.sha256"
)
sort "$state/subjects.sha256" | cmp - "$tmp/upload.sha256"

printf 'different archive\n' > "$dist/hometower-$TAG-linux-amd64.tar.gz"
(cd "$dist" && sha256sum hometower-* > SHA256SUMS)
if bash "$script" recheck "$verifier" "$dist" "$state" > "$tmp/upload" 2> "$tmp/error"; then
  echo "release-assets selftest: accepted a changed asset and regenerated checksums" >&2
  exit 1
fi
grep -q 'subject digests changed' "$tmp/error"
[[ ! -s "$tmp/upload" ]]

GITHUB_EVENT_NAME=push bash "$script" prepare "$verifier" "$dist" "$tmp/push"
[[ -f "$tmp/push/subjects.sha256" && ! -e "$tmp/push/provenance.json" ]]
echo "release-assets selftest: dispatch and tag identities, eight exact subjects and changed digest rejection passed"
