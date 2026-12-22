#!/usr/bin/env bash
# Prepare the attestation subjects and recheck them before publication.
set -euo pipefail

operation="$1"
verifier="$2"
dist="$3"
state="$4"
subjects="$state/subjects.sha256"
case "$operation" in
  prepare)
    mkdir -p "$state"
    # Pin the checksum manifest before the verifier reads it. The verifier
    # confirms that it covers the exact release set and validates each file.
    cp "$dist/SHA256SUMS" "$state/SHA256SUMS"
    "$verifier" -dist "$dist" -version "$TAG" -commit "$PEELED_SHA" > "$state/assets"
    cmp "$state/SHA256SUMS" "$dist/SHA256SUMS"
    manifest="$(cat "$state/SHA256SUMS")"
    {
      printf '%s\n' "$manifest"
      (cd "$state" && sha256sum SHA256SUMS)
    } > "$subjects"
    (cd "$dist" && sha256sum --check --status "$subjects")

    if [[ "$GITHUB_EVENT_NAME" == workflow_dispatch ]]; then
      # Dispatch checks out the workflow revision and builds a different
      # worktree. Record both in the standard SLSA predicate. The signing
      # action also binds the publisher's workflow identity through OIDC.
      jq -n \
        --arg repo "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
        --arg workflowRef "$GITHUB_WORKFLOW_REF" --arg workflowSha "$GITHUB_WORKFLOW_SHA" \
        --arg dispatchRef "$GITHUB_REF" --arg dispatchSha "$GITHUB_SHA" \
        --arg sourceRef "refs/tags/$TAG" --arg tagObject "$TAG_SHA" --arg commit "$PEELED_SHA" \
        --arg run "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT" \
        '{
          buildDefinition: {
            buildType: ($repo + "/blob/main/.github/workflows/release.yml"),
            externalParameters: {
              workflow: {ref: $workflowRef, sha: $workflowSha},
              source: {ref: $sourceRef, tagObject: $tagObject, commit: $commit}
            },
            internalParameters: {eventName: "workflow_dispatch"},
            resolvedDependencies: [
              {uri: ("git+" + $repo + "@" + $dispatchRef), digest: {gitCommit: $dispatchSha}},
              {uri: ("git+" + $repo + "@" + $sourceRef), digest: {gitCommit: $commit, gitTagObject: $tagObject}}
            ]
          },
          runDetails: {builder: {id: "https://github.com/actions/runner"}, metadata: {invocationId: $run}}
        }' > "$state/provenance.json"
    fi
    ;;
  recheck)
    paths="$("$verifier" -dist "$dist" -version "$TAG" -commit "$PEELED_SHA")"
    if [[ "$paths" != "$(cat "$state/assets")" ]]; then
      echo "refusing to publish: the verified file list changed" >&2
      exit 1
    fi
    (cd "$dist" && sha256sum --check --status "$subjects") ||
      { echo "refusing to publish: the verified subject digests changed" >&2; exit 1; }
    printf '%s\n' "$paths"
    ;;
  *) echo "release-assets: expected prepare or recheck" >&2; exit 2 ;;
esac
