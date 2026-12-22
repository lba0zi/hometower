#!/usr/bin/env bash
# Check installed and shipped dependency licenses against the policy and NOTICE.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
exec "${GO:-go}" run ./tools/gen-sbom -check -notice NOTICE
