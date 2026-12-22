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

addresses="(^|[^0-9.])${PRIVATE_A}[.]${PRIVATE_B}[.]${OCTET}[.]${OCTET}"
private_ten="(^|[^0-9.])${LOOPBACK_A}[.]${OCTET}[.]${OCTET}[.]${OCTET}"
private_172="(^|[^0-9.])${DOC_A}[.](1[6-9]|2[0-9]|3[01])[.]${OCTET}[.]${OCTET}"
personal="/(${HOME_A}|${HOME_B}|${HOME_C})/[A-Za-z0-9._-]+"
notes="${DOCDIR_A}/${DOCDIR_B}"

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
  while IFS= read -r file; do
    [ -f "$file" ] || continue
    grep -Iq . "$file" 2>/dev/null || continue
    if grep -Eq "$addresses|$private_ten|$private_172" "$file"; then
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

# Use the same rules for committed trees and complete commit messages. No
# matched text, user-controlled filename or ref name is written to a log.
scan_history() {
  local repo="$1" shallow commits commit message status
  local pattern="$addresses|$private_ten|$private_172|$personal|$notes"
  local rule
  for rule in "${KEY_MARKERS[@]}" "${TOKEN_PATTERNS[@]}"; do
    pattern+="|$rule"
  done

  shallow="$(git -C "$repo" rev-parse --is-shallow-repository 2>/dev/null)" || return 2
  if [ "$shallow" != false ]; then
    report "history is shallow; fetch complete history before scanning"
    return 2
  fi

  commits="$(GIT_NO_REPLACE_OBJECTS=1 git -C "$repo" rev-list --all HEAD 2>/dev/null)" || return 2
  for commit in $commits; do
    status=0
    GIT_NO_REPLACE_OBJECTS=1 git -C "$repo" grep --no-textconv -I -q -E "$pattern" "$commit" -- . 2>/dev/null || status=$?
    case "$status" in
      0) report "commit $commit has a privacy or credential pattern in its tree" ;;
      1) ;;
      *) return 2 ;;
    esac

    message="$(GIT_NO_REPLACE_OBJECTS=1 git -C "$repo" show -s --format=%B "$commit" 2>/dev/null)" || return 2
    status=0
    grep -Eq "$pattern" <<< "$message" || status=$?
    case "$status" in
      0) report "commit $commit has a privacy or credential pattern in its message" ;;
      1) ;;
      *) return 2 ;;
    esac
  done
}

history_selftest() (
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
  local repo="$SELFTEST_TMP/repo" log="$SELFTEST_TMP/history.log" fake="$1"
  git init -q --template= "$repo"
  git -C "$repo" -c user.name=Fixture -c user.email=fixture@example.com \
    commit -qm "clean subject" -m "clean body" --allow-empty
  (scan_history "$repo" && test "$violations" -eq 0)

  # A side ref with a subject hit and a separate body hit, plus an older
  # tree hit that is removed before HEAD. Keep all synthetic values out of logs.
  git -C "$repo" switch -qc side
  git -C "$repo" -c user.name=Fixture -c user.email=fixture@example.com \
    commit -qm "synthetic subject $fake" --allow-empty
  cp "$SELFTEST_TMP/dirty/leak.txt" "$repo/fixture.txt"
  git -C "$repo" add fixture.txt
  git -C "$repo" -c user.name=Fixture -c user.email=fixture@example.com \
    commit -qm "innocent subject" -m "synthetic body $fake"
  git -C "$repo" rm -q fixture.txt
  git -C "$repo" -c user.name=Fixture -c user.email=fixture@example.com commit -qm "remove fixture"
  git -C "$repo" switch -q -
  (scan_history "$repo" && test "$violations" -eq 3) 2>"$log"
  test "$(grep -c 'pattern in its message' "$log")" -eq 2
  test "$(grep -c 'pattern in its tree' "$log")" -eq 1
  if grep -Fq "$fake" "$log"; then
    echo "privacy-scan selftest: history output included the matched text" >&2
    return 1
  fi

  git clone -q --depth=1 --single-branch "file://$repo" "$SELFTEST_TMP/shallow"
  local status=0
  scan_history "$SELFTEST_TMP/shallow" 2>"$log" || status=$?
  test "$status" -eq 2
  grep -q 'history is shallow' "$log"
)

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
  violations=0
  history_selftest "$fake_github_token"
  echo "privacy-scan selftest: history checks passed (subject, body, tree, redaction and shallow checkout)"
  echo "privacy-scan selftest: ok (address, path, key and token rules all fired)"
}

if [ "${1:-}" = "--selftest" ]; then
  selftest
  exit 0
fi

cd "$ROOT"
violations=0
if [ "${1:-}" = "--history" ]; then
  scan_history "$ROOT" || { echo "privacy-scan: could not scan complete Git history" >&2; exit 2; }
else
  scan_tree .
  scan_username .
fi

if [ "$violations" -ne 0 ]; then
  echo "privacy-scan: $violations violation(s) found" >&2
  exit 1
fi
echo "privacy-scan: no privacy or credential pattern found"
