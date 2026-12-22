#!/usr/bin/env bash
# Static privacy and credential scan for the HomeTower repository.
#
# Scan tracked working-tree text and recognize known privacy and credential
# patterns. History mode also checks Git metadata. Keep diagnostics redacted.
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
  if [ "${2:-}" = tracked ]; then
    git -C "$1" ls-files -z --cached
    return
  fi
  find "$1" \
    -name .git -prune -o \
    -name node_modules -prune -o \
    -name dist -prune -o \
    -name bin -prune -o \
    -name .tmp -prune -o \
    -path "*/internal/webui/assets/assets" -prune -o \
    -path "*/internal/webui/assets/index.html" -prune -o \
    -type f -print0
}

scan_tree() {
  local root="$1"
  while IFS= read -r -d '' file; do
    if [ "${2:-}" = tracked ]; then file="./$file"; fi
    [ -f "$file" ] && [ ! -L "$file" ] || continue
    grep -Iq . "$file" 2>/dev/null || continue
    if grep -Eq "$addresses|$private_ten|$private_172" "$file"; then
      report_class address "tracked text contains a private network address"
    fi
    if grep -Eq "$personal|$notes" "$file"; then
      report_class path "tracked text contains a personal path"
    fi
    local marker
    for marker in "${KEY_MARKERS[@]}"; do
      if grep -Fq "$marker" "$file"; then
        report_class key "tracked text contains private key material"
        break
      fi
    done
    local pattern
    for pattern in "${TOKEN_PATTERNS[@]}"; do
      if grep -Eq "$pattern" "$file"; then
        report_class token "tracked text contains a token pattern"
        break
      fi
    done
  done < <(files "$root" "${2:-}")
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
      echo "privacy-scan: skipping a generic account name"
      return 0
    fi
  done
  while IFS= read -r -d '' file; do
    if [ "${2:-}" = tracked ]; then file="./$file"; fi
    [ -f "$file" ] && [ ! -L "$file" ] || continue
    grep -Iq . "$file" 2>/dev/null || continue
    # The Go module placeholder path is the single documented exception.
    if grep -Ev "$MODULE_PATH" "$file" | grep -Fq "$user"; then
      report "tracked text contains the machine username outside the module path"
    fi
  done < <(files "$root" "${2:-}")
  return 0
}

# Use the same rules for committed trees and complete commit messages. No
# matched text, user-controlled filename or ref name is written to a log.
scan_history() {
  local repo="$1" shallow commits commit message status identities refs oid type ref tag target
  local -a result
  local -A seen_tags=()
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

  local -a git_repo=(env GIT_NO_REPLACE_OBJECTS=1 git -C "$repo")
  commits="$("${git_repo[@]}" rev-list --all HEAD 2>/dev/null)" || return 2
  for commit in $commits; do
    status=0
    GIT_NO_REPLACE_OBJECTS=1 git -C "$repo" grep --no-textconv -I -q -E "$pattern" "$commit" -- . 2>/dev/null || status=$?
    case "$status" in
      0) report "commit $commit has a privacy or credential pattern in its tree" ;;
      1) ;;
      *) return 2 ;;
    esac
    # Do not stop reading paths early. A Git failure must fail the scan even
    # when the matcher already saw a hit.
    if "${git_repo[@]}" ls-tree -rz --name-only "$commit" 2>/dev/null |
      grep -zE "$pattern" >/dev/null; then
      report "commit $commit has a privacy or credential pattern in a filename"
    else
      result=("${PIPESTATUS[@]}")
      [[ "${result[0]}" == 0 && "${result[1]}" == 1 ]] || return 2
    fi
    message="$("${git_repo[@]}" show -s --format=%B "$commit" 2>/dev/null)" || return 2
    status=0
    grep -Eq "$pattern" <<< "$message" || status=$?
    case "$status" in
      0) report "commit $commit has a privacy or credential pattern in its message" ;;
      1) ;;
      *) return 2 ;;
    esac
    identities="$("${git_repo[@]}" show -s --format='%an%n%ae%n%cn%n%ce' "$commit" 2>/dev/null)" || return 2
    if grep -Eq "$pattern" <<< "$identities"; then
      report "commit $commit has a privacy or credential pattern in author or committer metadata"
    fi
  done
  refs="$("${git_repo[@]}" for-each-ref --format='%(objectname) %(objecttype) %(refname)' 2>/dev/null)" || return 2
  while read -r oid type ref; do
    if grep -Eq "$pattern" <<< "$ref"; then
      report "object $oid has a privacy or credential pattern in a ref name"
    fi
    while [ "$type" = tag ] && [[ ! ${seen_tags[$oid]+seen} ]]; do
      seen_tags["$oid"]=1
      tag="$("${git_repo[@]}" cat-file tag "$oid" 2>/dev/null)" || return 2
      if grep -Eq "$pattern" <<< "$tag"; then
        report "tag object $oid has a privacy or credential pattern in its annotation or tagger metadata"
      fi
      # Follow the immediate target instead of peeling past inner annotations.
      target="${tag%%$'\n'*}"
      [[ "$target" =~ ^object\ ([0-9a-f]{40}|[0-9a-f]{64})$ ]] || return 2
      oid="${BASH_REMATCH[1]}"
      type="$("${git_repo[@]}" cat-file -t "$oid" 2>/dev/null)" || return 2
    done
  done <<< "$refs"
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

  printf '%s\n' 'clean file content' > "$repo/$fake.txt"
  git -C "$repo" add -- "$fake.txt"
  git -C "$repo" -c user.name="$fake" -c user.email=fixture@example.com commit -qm metadata
  git -C "$repo" branch "test-$fake"
  git -C "$repo" -c user.name=Fixture -c user.email=fixture@example.com \
    tag -am "synthetic tag annotation $fake" fixture-tag
  (scan_history "$repo" && test "$violations" -eq 7) 2>"$log"
  grep -q 'pattern in a filename' "$log"
  grep -q 'author or committer metadata' "$log"
  grep -q 'pattern in a ref name' "$log"
  grep -q 'annotation or tagger metadata' "$log"
  ! grep -Fq "$fake" "$log"

  git clone -q --depth=1 --single-branch "file://$repo" "$SELFTEST_TMP/shallow"
  local status=0
  scan_history "$SELFTEST_TMP/shallow" 2>"$log" || status=$?
  test "$status" -eq 2
  grep -q 'history is shallow' "$log"
)

nested_tag_selftest() (
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
  local repo="$SELFTEST_TMP/nested" log="$SELFTEST_TMP/nested.log" fake="$1" inner status=0
  git init -q --template= "$repo"
  cd "$repo"
  git -c user.name=Fixture -c user.email=fixture@example.com commit -qm clean --allow-empty
  git -c user.name=Fixture -c user.email=fixture@example.com tag -am "synthetic annotation $fake" inner
  inner="$(git rev-parse refs/tags/inner)"
  git -c user.name=Fixture -c user.email=fixture@example.com -c advice.nestedTag=false tag -am clean outer inner
  git tag alias refs/tags/outer
  git tag -d inner >/dev/null
  bash "$ROOT/tests/scripts/privacy-scan.sh" --history . >"$log" 2>&1 || status=$?
  test "$status" -eq 1
  test "$(grep -Fc "tag object $inner has a privacy or credential pattern in its annotation or tagger metadata" "$log")" -eq 1
  grep -q '1 violation(s) found' "$log"
  ! grep -Fq "$fake" "$log"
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
  nested_tag_selftest "$fake_github_token"
  echo "privacy-scan selftest: history checks passed (text, filenames, identities, refs, nested tags, relative paths, redaction and shallow checkout)"
  echo "privacy-scan selftest: ok (address, path, key and token rules all fired)"
}

if [ "${1:-}" = "--selftest" ]; then
  selftest
  exit 0
fi

violations=0
if [[ "${1:-}" == --history || "${1:-}" == --release ]]; then
  scan_history "${2:-$ROOT}" || { echo "privacy-scan: could not scan complete Git history" >&2; exit 2; }
fi
if [[ "${1:-}" != --history ]]; then
  if [[ "${1:-}" == --release ]]; then ROOT="${2:?missing release tree}"; fi
  cd "$ROOT"
  scan_tree . tracked
  scan_username . tracked
fi

if [ "$violations" -ne 0 ]; then
  echo "privacy-scan: $violations violation(s) found" >&2
  exit 1
fi
echo "privacy-scan: no privacy or credential pattern found"
