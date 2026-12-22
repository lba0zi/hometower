#!/usr/bin/env bash
# Resolve build identity or validate the exact tag and notes for publication.
set -euo pipefail
export LC_ALL=C

fail() {
  echo "release-version: $1" >&2
  exit 1
}

valid_version() {
  local number='(0|[1-9][0-9]*)'
  local id="(${number}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
  local pattern="^v${number}[.]${number}[.]${number}(-${id}([.]${id})*)?$"
  [[ "$1" =~ $pattern ]]
}

case "${1:-}" in
  resolve)
    if [[ ${HOMETOWER_VERSION_INPUT+x} ]]; then
      version="$HOMETOWER_VERSION_INPUT"
    else
      version=''
      if git rev-parse --verify HEAD >/dev/null 2>&1; then
        tags="$(git tag --points-at HEAD)"
        while IFS= read -r tag; do
          valid_version "$tag" || continue
          [[ -z "$version" ]] || fail "multiple release tags point at HEAD; specify VERSION"
          version="$tag"
        done <<< "$tags"
      fi
      version="${version:-v0.0.0-dev}"
    fi
    valid_version "$version" || fail "VERSION must be vMAJOR.MINOR.PATCH with an optional prerelease"
    printf '%s\n' "$version"
    ;;
  tag)
    valid_version "${2:-}" || fail "publication requires a valid version tag"
    [[ "$2" != v0.0.0-dev ]] || fail "the development version cannot be published"
    printf '%s\n' "$2"
    ;;
  notes)
    tag="$(bash "${BASH_SOURCE[0]}" tag "${2:-}")"
    notes="docs/releases/$tag.md"
    if [[ ! -f "$notes" || -L "$notes" || -L docs/releases || -L docs ]] ||
       ! grep -q '[^[:space:]]' "$notes"; then
      fail "missing or blank release notes at $notes"
    fi
    heading=''
    IFS= read -r heading < "$notes" || true
    case "${heading%$'\r'}" in
      "# HomeTower $tag" | "# HomeTower $tag — "*) ;;
      *) fail "release notes must open with the exact HomeTower version $tag" ;;
    esac
    if ! sed '1d' "$notes" | grep '[^[:space:]]' >/dev/null; then
      fail "missing release notes body at $notes"
    fi
    printf '%s\n' "$notes"
    ;;
  publish)
    tag="$(bash "${BASH_SOURCE[0]}" tag "${2:-}")"
    version="$(bash "${BASH_SOURCE[0]}" resolve)"
    [[ "$version" == "$tag" ]] || fail "VERSION does not match the publication tag"
    peeled="$(git rev-parse --verify "refs/tags/$tag^{commit}" 2>/dev/null)" ||
      fail "the publication tag does not point to a commit"
    [[ "$(git rev-parse HEAD)" == "$peeled" ]] ||
      fail "the publication tag does not point to HEAD"
    bash "${BASH_SOURCE[0]}" notes "$tag"
    ;;
  prerelease)
    tag="$(bash "${BASH_SOURCE[0]}" tag "${2:-}")"
    case "$tag" in
      v0.1.* | *-*) printf '%s\n' true ;;
      *) printf '%s\n' false ;;
    esac
    ;;
  legacy)
    tag="$(bash "${BASH_SOURCE[0]}" tag "${2:-}")"
    # The historical NOTICE format is accepted only for these immutable trees.
    case "$tag:$(git rev-parse HEAD)" in
      v0.1.0:2c580ff2382624182ef7c7080d3c96e8becc1b73 | \
      v0.1.1:5d297e3a61b3173cfd478805f52556888b4513f6) printf '%s\n' true ;;
      *) printf '%s\n' false ;;
    esac
    ;;
  *) fail "expected resolve, tag, notes, publish, prerelease or legacy" ;;
esac
