#!/usr/bin/env bash
# Run from the workflow revision, including when validating an older tag.
set -euo pipefail
source="$1"
tag="$2"
legacy="$3"
bash tests/scripts/privacy-scan.sh --release "$source"
if [[ "$legacy" == true ]]; then
  # Both historical targets print private matches. Run them separately
  # with closed diagnostics, retaining all their checks and exit statuses.
  make -C "$source" -o privacy-scan test VERSION="$tag"
  if ! make -C "$source" privacy-scan pre-public-check VERSION="$tag" >/dev/null 2>&1; then
    echo "legacy privacy or pre-public checks failed (diagnostics withheld)" >&2
    exit 1
  fi
else
  make -C "$source" test pre-public-check VERSION="$tag"
fi
bash tests/scripts/privacy-scan.sh --history "$source"
