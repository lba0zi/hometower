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

validate_notes() {
  local tag="$1" notes="$2" heading='' line remainder match
  # Capture the entire concrete version, including unsupported suffixes.
  local concrete='v[0-9]+[.][0-9]+[.][0-9]+[0-9A-Za-z]*([.+_-][0-9A-Za-z-]+)*'
  # Match the whole candidate before checking membership. A platform prefix
  # alone cannot distinguish a directory, a wrong extension or a stale file.
  local asset='[[:alnum:]_+-]*(hometower-v?[0-9]|SHA256SUMS)[[:alnum:].+_%-]*'
  local download='/releases/download/([[:alnum:].+_%/-]*)'
  local arch os dir file path
  local -A files=([SHA256SUMS]=1 ["hometower-$tag-sbom.cdx.json"]=1) dirs=()
  for arch in amd64 arm64; do
    for os in linux darwin windows; do
      dir="hometower-$tag-$os-$arch"
      dirs[$dir]=1
      if [[ "$os" == windows ]]; then files[$dir.zip]=1; else files[$dir.tar.gz]=1; fi
    done
  done
  local assignment="(^|[^[:alnum:]_])VERSION[[:blank:]]*=[[:blank:]]*[\"']?($concrete)"
  IFS= read -r heading < "$notes" || true
  case "${heading%$'\r'}" in
    "# HomeTower $tag" | "# HomeTower $tag — "*) ;;
    *) fail "release notes must open with the exact HomeTower version $tag" ;;
  esac
  if ! sed '1d' "$notes" | grep '[^[:space:]]' >/dev/null; then
    fail "missing release notes body"
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    remainder="$line"
    while [[ "$remainder" =~ $download ]]; do
      match="${BASH_REMATCH[0]}"
      path="${BASH_REMATCH[1]}"
      file="${path##*/}"
      # Other projects may also be linked from an upgrade guide.
      if [[ "${remainder%%"$match"*}" == */[Hh]ome[Tt]ower || "$file" == hometower-* || "$file" == SHA256SUMS* ]]; then
        [[ -n "$file" && "$path" == "$tag/$file" && -n "${files[$file]:-}" ]] ||
          fail "release notes download must reference a published asset of $tag"
      fi
      remainder="${remainder#*"$match"}"
    done
    remainder="$line"
    while [[ "$remainder" =~ $asset ]]; do
      match="${BASH_REMATCH[0]}"
      file="${match%.}"
      [[ -n "${files[$file]:-}" || -n "${dirs[$file]:-}" ]] ||
        fail "release notes reference an unknown asset or directory for $tag"
      remainder="${remainder#*"$match"}"
    done
    while [[ "$line" =~ $assignment ]]; do
      [[ "${BASH_REMATCH[2]}" == "$tag" ]] ||
        fail "release notes build version ${BASH_REMATCH[2]} must identify $tag"
      match="${BASH_REMATCH[0]}"
      line="${line#*"$match"}"
    done
  done < "$notes"
}

release_notes_path() {
  local notes="docs/releases/$1.md"
  if [[ ! -f "$notes" || -L "$notes" || -L docs/releases || -L docs ]] ||
     ! grep -q '[^[:space:]]' "$notes"; then
    fail "missing or blank release notes at $notes"
  fi
  printf '%s\n' "$notes"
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
  event-tag)
    case "${2:-}" in
      push) tag="${3:-}" ;;
      workflow_dispatch) tag="${4:-}" ;;
      *) fail "publication requires a tag push or a manual dispatch" ;;
    esac
    bash "${BASH_SOURCE[0]}" tag "$tag"
    ;;
  notes)
    tag="$(bash "${BASH_SOURCE[0]}" tag "${2:-}")"
    notes="$(release_notes_path "$tag")"
    validate_notes "$tag" "$notes"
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
    notes="$(release_notes_path "$tag")"
    if [[ "$tag:$peeled" == v0.1.0:2c580ff2382624182ef7c7080d3c96e8becc1b73 ]]; then
      # Only the original, immutable preview notes get this mapping.
      [[ "$(git hash-object "$notes")" == "$(git rev-parse "$peeled:$notes")" ]] ||
        fail "the historical notes differ from the audited tag"
      [[ -n "${3:-}" ]] || fail "the historical release requires a rendered notes path"
      sed 's/v0[.]1[.]0-preview/v0.1.0/g' "$notes" > "$3"
      notes="$3"
    fi
    validate_notes "$tag" "$notes"
    printf '%s\n' "$notes"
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
  *) fail "expected resolve, tag, event-tag, notes, publish, prerelease or legacy" ;;
esac
