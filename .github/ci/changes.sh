#!/usr/bin/env bash
# The `changes` decision (issue #42). Run from the repository root with EVENT, BEFORE and REF set
# from the GitHub context and GITHUB_OUTPUT pointing at the step output file. Writes rust, sdk,
# full, test_os and sdk_os. Anything it cannot classify runs everything. Tested by test-changes.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${EVENT:?}" "${REF:?}" "${GITHUB_OUTPUT:?}"
BEFORE=${BEFORE:-}

full=true
[ "$EVENT" = pull_request ] && full=false

if [ "$EVENT" = pull_request ]; then
  # actions/checkout with fetch-depth 2: HEAD is the merge commit, HEAD^1 the base.
  files=$(bash "$here/changed-files.sh" HEAD^1 HEAD 2>/dev/null) || files="(unknown)"
elif [ "$EVENT" = push ] && [ "$REF" = refs/heads/main ] \
    && [ -n "$BEFORE" ] && [ "$BEFORE" != 0000000000000000000000000000000000000000 ] \
    && git fetch --no-tags --depth=1 origin "$BEFORE" >/dev/null 2>&1; then
  files=$(bash "$here/changed-files.sh" "$BEFORE" HEAD 2>/dev/null) || files="(unknown)"
else
  files="(everything)"
fi
[ -n "$files" ] || files="(unknown)"

classes=$(printf '%s\n' "$files" | bash "$here/classify.sh")
rust=$(printf '%s\n' "$classes" | sed -n 's/^rust=//p')
sdk=$(printf '%s\n' "$classes" | sed -n 's/^sdk=//p')
case "$rust$sdk" in
  truetrue|truefalse|falsetrue|falsefalse) ;;
  *) echo "::error::classifier output not understood"; exit 1 ;;
esac

if [ "$full" = true ]; then
  test_os='["ubuntu-latest","macos-latest","windows-latest"]'
  sdk_os='["ubuntu-latest","windows-latest"]'
else
  test_os='["ubuntu-latest"]'
  sdk_os='["ubuntu-latest"]'
fi
{
  echo "rust=$rust"
  echo "sdk=$sdk"
  echo "full=$full"
  echo "test_os=$test_os"
  echo "sdk_os=$sdk_os"
} >> "$GITHUB_OUTPUT"
echo "event=$EVENT full=$full rust=$rust sdk=$sdk"
# File names come from the change; stop the runner from reading them as workflow commands.
token=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
echo "::stop-commands::$token"
echo "changed files:"
printf '%s\n' "$files" | sed 's/^/  /'
echo "::$token::"
