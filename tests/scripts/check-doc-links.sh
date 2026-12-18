#!/usr/bin/env bash
# Check that every relative Markdown link in the repository resolves to a file.
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

broken=0
checked=0

while IFS= read -r doc; do
  dir="$(dirname "$doc")"
  while IFS= read -r target; do
    [ -n "$target" ] || continue
    case "$target" in
      http://*|https://*|mailto:*|tel:*|"#"*|data:*) continue ;;
    esac
    target="${target%%#*}"
    target="${target%%\?*}"
    [ -n "$target" ] || continue
    checked=$((checked + 1))
    if [ ! -e "$dir/$target" ]; then
      echo "doc-links: $doc -> $target does not exist" >&2
      broken=$((broken + 1))
    fi
  done < <(grep -oE "\]\([^)]+\)" "$doc" | sed -E "s/^\]\(//; s/\)$//" || true)
done < <(find . -name "*.md" -not -path "./web/node_modules/*" -not -path "./.git/*" | sort)

if [ "$broken" -ne 0 ]; then
  echo "doc-links: $broken broken link(s) among $checked checked" >&2
  exit 1
fi
echo "doc-links: $checked relative link(s) checked, all resolve"
