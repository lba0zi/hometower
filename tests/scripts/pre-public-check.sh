#!/usr/bin/env bash
# The read only review a maintainer runs before HomeTower is made public.
#
# It never changes a file and never rewrites history. It checks the governance
# files, the pinned workflow actions, the privacy, documentation and license
# checks, the whole commit history and the state of the working tree.
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

failures=0

fail() {
  echo "pre-public-check: FAIL: $1" >&2
  failures=$((failures + 1))
}

ok() {
  echo "pre-public-check: ok: $1"
}

# ---------------------------------------------------------------------------
# 1. the governance and documentation files
# ---------------------------------------------------------------------------
required=(
  LICENSE
  NOTICE
  README.md
  README.zh-CN.md
  CONTRIBUTING.md
  CODE_OF_CONDUCT.md
  SECURITY.md
  CHANGELOG.md
  .github/PULL_REQUEST_TEMPLATE.md
  .github/workflows/ci.yml
  .github/workflows/release.yml
  .github/dependabot.yml
)

for file in "${required[@]}"; do
  if [ ! -s "$file" ]; then
    fail "missing or empty: $file"
  fi
done

shopt -s nullglob
issue_templates=(.github/ISSUE_TEMPLATE/*)
release_notes=(docs/releases/*.md)
shopt -u nullglob
if [ "${#release_notes[@]}" -eq 0 ]; then
  fail "no release notes in docs/releases"
fi
if [ "${#issue_templates[@]}" -eq 0 ]; then
  fail "no issue template in .github/ISSUE_TEMPLATE"
fi
for file in "${issue_templates[@]}"; do
  if [ ! -s "$file" ]; then
    fail "empty issue template: $file"
  fi
done
ok "the governance and documentation files exist and are not empty"

# ---------------------------------------------------------------------------
# 2. every action is pinned to a full commit SHA
# ---------------------------------------------------------------------------
for workflow in .github/workflows/*.yml; do
  previous=""
  while IFS= read -r line; do
    case "$line" in
      *uses:*)
        ref="${line#*uses: }"
        ref="${ref%% *}"
        ref="${ref%%#*}"
        case "$ref" in
          *@*) ;;
          *)
            fail "$workflow: a uses line has no ref: $ref"
            previous="$line"
            continue
            ;;
        esac
        sha="${ref##*@}"
        if ! printf %s "$sha" | grep -Eq '^[0-9a-f]{40}$'; then
          fail "$workflow: $ref is not pinned to a 40 character commit SHA"
        fi
        case "$previous" in
          *"#"*) ;;
          *) fail "$workflow: $ref has no version comment on the line above" ;;
        esac
        ;;
    esac
    previous="$line"
  done < "$workflow"
done
ok "every workflow action is pinned to a commit SHA with a version comment"

# ---------------------------------------------------------------------------
# 3. the privacy, documentation and license checks
# ---------------------------------------------------------------------------
if bash tests/scripts/privacy-scan.sh > /dev/null && bash tests/scripts/privacy-scan.sh --selftest > /dev/null; then
  ok "the privacy scan and its self test pass"
else
  fail "the privacy scan or its self test failed"
fi

if bash tests/scripts/check-doc-links.sh > /dev/null; then
  ok "every relative documentation link resolves"
else
  fail "the documentation link check reported a problem"
fi

if bash tests/scripts/check-licenses.sh > /dev/null; then
  ok "included dependency licenses are allowed and NOTICE matches"
else
  fail "the dependency license check reported a problem"
fi

# ---------------------------------------------------------------------------
# 4. the whole commit history
# ---------------------------------------------------------------------------
if bash tests/scripts/privacy-scan.sh --history > /dev/null; then
  ok "no privacy or credential pattern in reachable Git contents or scanned metadata"
else
  fail "the complete commit history did not pass the privacy scan"
fi

# ---------------------------------------------------------------------------
# 5. the working tree
# ---------------------------------------------------------------------------
status="$(git status --porcelain)"
if [ -n "$status" ]; then
  fail "the working tree is not clean"
else
  ok "the working tree is clean"
fi

forbidden="$(find . -name .git -prune -o -path ./web/node_modules -prune -o -path ./dist -prune -o -type f '(' -name '*.pyc' -o -name '*.db' -o -name '*.sqlite' -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name '*.key' ')' -print)"
if [ -n "$forbidden" ]; then
  fail "a bytecode, database or key file is present in the working tree"
else
  ok "no bytecode, database or key file in the working tree"
fi

if [ "$failures" -ne 0 ]; then
  echo "pre-public-check: $failures check(s) failed" >&2
  exit 1
fi

echo "pre-public-check: every check passed"
