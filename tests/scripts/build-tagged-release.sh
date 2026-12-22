#!/usr/bin/env bash
# Run from the workflow revision. Build from a separate, verified tag worktree.
set -euo pipefail
trusted="$(pwd -P)"
source="$1"
tool_dir="$2"
tag="$3"
legacy="$4"
# Check the source before executing any target from the tag.
bash "$trusted/tests/scripts/privacy-scan.sh" --release "$source"
mkdir -p "$tool_dir"
go build -o "$tool_dir/" ./tools/gen-sbom ./tools/make-zip ./tools/verify-release
settings=()
if [ "$legacy" = true ]; then
  # The legacy pnpm manifest does not register the graph reporter. Loading
  # this config uses the original settings and adds the same reporter.
  make -C "$source" web-install
  cp "$trusted/web/bundle-graph.mjs" "$source/web/node_modules/.hometower-bundle-graph.mjs"
  cp "$trusted/tests/scripts/legacy-vite.config.mjs" "$source/web/node_modules/.hometower-release.config.mjs"
  settings+=(WEB_CONFIG_FLAGS="--config node_modules/.hometower-release.config.mjs" NOTICE_FLAGS=-legacy-notice)
fi
make -C "$source" -f "$trusted/Makefile" release VERSION="$tag" \
  RELEASE_TOOLS_DIR="$tool_dir" RELEASE_SCRIPTS="$trusted/tests/scripts" "${settings[@]}"
