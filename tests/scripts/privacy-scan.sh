#!/usr/bin/env bash
# Static privacy and credential scan for the HomeTower repository.
#
# The scan fails when a file in the working tree contains a private network
# address, a personal home path, the current machine username outside the Go
# module placeholder path, private key material or a well known token prefix.
#
# Every pattern is assembled from fragments, so this script never contains the
# literal text it searches for and needs no self exclusion list.
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

OCTET="[0-9]{1,3}"
PRIVATE_A="192"
PRIVATE_B="168"
LOOPBACK_A="10"
DOC_A="172"
HOME_A="home"
HOME_B="Users"
HOME_C="root"
DOCDIR_A="Documents"
DOCDIR_B="Obsidian"

KEY_MARKERS=(
  "BEGIN OPENSSH ""PRIVATE KEY"
  "BEGIN RSA ""PRIVATE KEY"
  "BEGIN EC ""PRIVATE KEY"
  "BEGIN ""PRIVATE KEY"
  "BEGIN PGP ""PRIVATE KEY"
)

TOKEN_PATTERNS=(
  "ghp""_[A-Za-z0-9]{20,}"
  "github_pat""_[A-Za-z0-9_]{20,}"
  "AKIA""[0-9A-Z]{16}"
  "xox""[baprs]-[A-Za-z0-9-]{10,}"
)

MODULE_PATH="github\.com/[A-Za-z0-9._-]+/hometower"

violations=0

# seen_class records which rule class fired, so the self test can assert that
# every rule is actually exercised.
declare -A seen_class=()

report() {
  printf 'privacy-scan: %s\n' "$1" >&2
  violations=$((violations + 1))
}

report_class() {
  seen_class["$1"]=1
  report "$2"
}

# files lists the text candidates of a directory tree, skipping generated and
# dependency directories.
files() {
  find "$1" \
    -name .git -prune -o \
    -name node_modules -prune -o \
    -name dist -prune -o \
    -name bin -prune -o \
    -name .tmp -prune -o \
    -path "*/internal/webui/assets/assets" -prune -o \
    -path "*/internal/webui/assets/index.html" -prune -o \
    -type f -print
}

scan_tree() {
  local root="$1"
  local addresses="${PRIVATE_A}\.${PRIVATE_B}\.${OCTET}\.${OCTET}"
  local loopback="(^|[^0-9.])${LOOPBACK_A}\.${OCTET}\.${OCTET}\.${OCTET}"
  local doc_range="(^|[^0-9.])${DOC_A}\.(1[6-9]|2[0-9]|3[01])\.${OCTET}\.${OCTET}"
  local personal="/(${HOME_A}|${HOME_B}|${HOME_C})/[A-Za-z0-9._-]+"
  local notes="${DOCDIR_A}/${DOCDIR_B}"

  while IFS= read -r file; do
    [ -f "$file" ] || continue
    grep -Iq . "$file" 2>/dev/null || continue
    if grep -Eq "$addresses|$loopback|$doc_range" "$file"; then
      report_class address "$file contains a private network address"
    fi
    if grep -Eq "$personal|$notes" "$file"; then
      report_class path "$file contains a personal path"
    fi
    local marker
    for marker in "${KEY_MARKERS[@]}"; do
      if grep -Fq "$marker" "$file"; then
        report_class key "$file contains private key material"
        break
      fi
    done
    local pattern
    for pattern in "${TOKEN_PATTERNS[@]}"; do
      if grep -Eq "$pattern" "$file"; then
        report_class token "$file contains a token pattern"
        break
      fi
    done
  done < <(files "$root")
  return 0
}

# Generic CI and system account names are never a personal identifier: on
# GitHub Actions the user is "runner", and scanning for it would fail the build
# as soon as any document mentions the word.
GENERIC_USERS="runner root ubuntu admin user build ci actions vagrant ec2-user postgres nobody daemon"

scan_username() {
  local root="$1"
  local user
  user="$(id -un)"
  [ -n "$user" ] || return 0
  local generic
  for generic in $GENERIC_USERS; do
    if [ "$user" = "$generic" ]; then
      echo "privacy-scan: skipping the generic account name $user"
      return 0
    fi
  done
  while IFS= read -r file; do
    [ -f "$file" ] || continue
    grep -Iq . "$file" 2>/dev/null || continue
    # The Go module placeholder path is the single documented exception.
    if grep -Ev "$MODULE_PATH" "$file" | grep -Fq "$user"; then
      report "$file contains the machine username outside the module path"
    fi
  done < <(files "$root")
  return 0
}

selftest() {
  SELFTEST_TMP="$(mktemp -d)"
  trap 'rm -rf "$SELFTEST_TMP"' EXIT
  mkdir -p "$SELFTEST_TMP/clean" "$SELFTEST_TMP/dirty"
  printf '%s\n' "nothing to see here" > "$SELFTEST_TMP/clean/ok.txt"

  # Synthetic values, assembled from fragments so this script never contains
  # the literal text it searches for. They have the real shape, so the token
  # rules are genuinely exercised instead of being fed their own regex.
  fake_github_token="ghp""_""0123456789abcdefghij"
  fake_cloud_key="AKIA""0123456789ABCDEF"
  {
    printf '%s\n' "address ${PRIVATE_A}.${PRIVATE_B}.1.10"
    printf '%s\n' "path /${HOME_A}/someone/.ssh/config"
    printf '%s\n' "----- ${KEY_MARKERS[0]} -----"
    printf '%s\n' "token ${fake_github_token}"
    printf '%s\n' "cloud key ${fake_cloud_key}"
  } > "$SELFTEST_TMP/dirty/leak.txt"

  violations=0
  seen_class=()
  scan_tree "$SELFTEST_TMP/clean"
  if [ "$violations" -ne 0 ]; then
    echo "privacy-scan selftest: a clean tree was reported as dirty" >&2
    exit 1
  fi
  scan_tree "$SELFTEST_TMP/dirty"
  if [ "$violations" -eq 0 ]; then
    echo "privacy-scan selftest: a planted leak was not detected" >&2
    exit 1
  fi
  local class
  for class in address path key token; do
    if [ -z "${seen_class[$class]:-}" ]; then
      echo "privacy-scan selftest: the $class rule did not fire on the planted leak" >&2
      exit 1
    fi
  done
  echo "privacy-scan selftest: ok (address, path, key and token rules all fired)"
}

if [ "${1:-}" = "--selftest" ]; then
  selftest
  exit 0
fi

cd "$ROOT"
violations=0
scan_tree "$ROOT"
scan_username "$ROOT"

if [ "$violations" -ne 0 ]; then
  echo "privacy-scan: $violations violation(s) found" >&2
  exit 1
fi
echo "privacy-scan: no privacy or credential pattern found"
