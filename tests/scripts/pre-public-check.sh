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
  docs/releases/v0.1.0.md
)

for file in "${required[@]}"; do
  if [ ! -s "$file" ]; then
    fail "missing or empty: $file"
  fi
done

shopt -s nullglob
issue_templates=(.github/ISSUE_TEMPLATE/*)
shopt -u nullglob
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
bash tests/scripts/privacy-scan.sh > /dev/null || fail "the privacy scan reported a problem"
bash tests/scripts/privacy-scan.sh --selftest > /dev/null || fail "the privacy scan self test failed"
ok "the privacy scan and its self test pass"

bash tests/scripts/check-doc-links.sh > /dev/null || fail "the documentation link check reported a problem"
ok "every relative documentation link resolves"

bash tests/scripts/check-licenses.sh > /dev/null || fail "the dependency license check reported a problem"
ok "every dependency license is allowed and NOTICE matches"

# ---------------------------------------------------------------------------
# 4. the whole commit history
# ---------------------------------------------------------------------------
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

OCTET='[0-9]{1,3}'
PRIVATE_A='192'
PRIVATE_B='168'
LOOPBACK_A='10'
DOC_A='172'
HOME_A='home'
HOME_B='Users'
HOME_C='root'

address="(^|[^0-9.])(${PRIVATE_A}[.]${PRIVATE_B}[.]${OCTET}[.]${OCTET}|${LOOPBACK_A}[.]${OCTET}[.]${OCTET}[.]${OCTET}|${DOC_A}[.](1[6-9]|2[0-9]|3[01])[.]${OCTET}[.]${OCTET})"
personal="/(${HOME_A}|${HOME_B}|${HOME_C})/[A-Za-z0-9._-]+"
token="ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}"

: > "$tmp/history.txt"
for commit in $(git rev-list --all); do
  git grep -I -n -E "$address|$personal|$token" "$commit" -- . 2>/dev/null >> "$tmp/history.txt" || true
done

key_markers=(
  "BEGIN OPENSSH ""PRIVATE KEY"
  "BEGIN RSA ""PRIVATE KEY"
  "BEGIN EC ""PRIVATE KEY"
  "BEGIN ""PRIVATE KEY"
  "BEGIN PGP ""PRIVATE KEY"
)
for commit in $(git rev-list --all); do
  for marker in "${key_markers[@]}"; do
    git grep -I -n -F -e "$marker" "$commit" -- . 2>/dev/null >> "$tmp/history.txt" || true
  done
done

sed -E "s/^[0-9a-f]{40}://" "$tmp/history.txt" | sort -u > "$tmp/history-unique.txt"
if [ -s "$tmp/history-unique.txt" ]; then
  echo "pre-public-check: the commit history holds material that must be reviewed before going public:" >&2
  cat "$tmp/history-unique.txt" >&2
  echo "pre-public-check: git log -S with the text of a line names the commits that carry it" >&2
  fail "the commit history is not clean; decide whether the history has to be flattened"
else
  ok "no private key marker, token prefix, private address or personal path in any commit"
fi

# ---------------------------------------------------------------------------
# 5. the working tree
# ---------------------------------------------------------------------------
status="$(git status --porcelain)"
if [ -n "$status" ]; then
  echo "$status" >&2
  fail "the working tree is not clean"
else
  ok "the working tree is clean"
fi

forbidden="$(find . -name .git -prune -o -path ./web/node_modules -prune -o -path ./dist -prune -o -type f '(' -name '*.pyc' -o -name '*.db' -o -name '*.sqlite' -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name '*.key' ')' -print)"
if [ -n "$forbidden" ]; then
  echo "$forbidden" >&2
  fail "a bytecode, database or key file is present in the working tree"
else
  ok "no bytecode, database or key file in the working tree"
fi

if [ "$failures" -ne 0 ]; then
  echo "pre-public-check: $failures check(s) failed" >&2
  exit 1
fi

echo "pre-public-check: every check passed"
