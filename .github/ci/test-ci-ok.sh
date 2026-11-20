#!/usr/bin/env bash
# Tests for ci-ok.sh (issue #42), against the frozen fixtures/ci.yml (not the live ci.yml, so
# adding a job to ci.yml needs no edit here) and against a copy with a gated `fuzz` job added.
# Run from anywhere: bash .github/ci/test-ci-ok.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0
count=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/fixture"
mkdir -p "$root/.github/workflows"
cp "$here/fixtures/ci.yml" "$root/.github/workflows/ci.yml"

# needs <changes result> <rust> <sdk> <full> <job=result>...
needs() {
  local cr=$1 rust=$2 sdk=$3 full=$4 j
  shift 4
  j=$(jq -n --arg r "$cr" --arg rust "$rust" --arg sdk "$sdk" --arg full "$full" \
    '{changes: {result: $r, outputs: ({rust: $rust, sdk: $sdk, full: $full} | with_entries(select(.value != "-")))}}')
  for kv in "$@"; do
    j=$(jq --arg k "${kv%%=*}" --arg v "${kv#*=}" '.[$k] = {result: $v, outputs: {}}' <<<"$j")
  done
  printf '%s' "$j"
}

# <name> <want 0|1> <dir> <NEEDS_JSON>
expect() {
  local name=$1 want=$2 dir=$3 got
  count=$((count + 1))
  if (cd "$dir" && NEEDS_JSON=$4 bash "$here/ci-ok.sh" > "$work/log.$count" 2>&1); then got=0; else got=1; fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name (exit $got)"
  else
    echo "FAIL $name: want exit $want, got $got"
    sed 's/^/       /' "$work/log.$count"
    fail=1
  fi
}

ok=(test=success lint=success sdk=success deny=success docker=success)
skip=(test=skipped lint=skipped sdk=skipped deny=skipped docker=skipped)
rustonly=(test=success lint=success sdk=skipped deny=success docker=success)
sdkonly=(test=skipped lint=skipped sdk=success deny=skipped docker=skipped)

expect "code change, all ran" 0 "$root" "$(needs success true true false "${ok[@]}")"
expect "docs only, all skipped" 0 "$root" "$(needs success false false false "${skip[@]}")"
expect "sdk only" 0 "$root" "$(needs success false true false "${sdkonly[@]}")"
expect "rust without sdk" 0 "$root" "$(needs success true false false "${rustonly[@]}")"
expect "test skipped although rust=true" 1 "$root" "$(needs success true true false test=skipped lint=success sdk=success deny=success docker=success)"
expect "sdk skipped although sdk=true" 1 "$root" "$(needs success true true false test=success lint=success sdk=skipped deny=success docker=success)"
expect "docker ran although rust=false" 1 "$root" "$(needs success false false false test=skipped lint=skipped sdk=skipped deny=skipped docker=success)"
expect "a job failed" 1 "$root" "$(needs success true true false test=failure lint=success sdk=success deny=success docker=success)"
expect "a job cancelled" 1 "$root" "$(needs success true true false test=success lint=cancelled sdk=success deny=success docker=success)"
expect "changes failed" 1 "$root" "$(needs failure - - - "${skip[@]}")"
expect "changes output missing" 1 "$root" "$(needs success - true false "${ok[@]}")"
expect "changes output missing, all skipped" 1 "$root" "$(needs success - false false "${skip[@]}")"
expect "changes output odd, all skipped" 1 "$root" "$(needs success false maybe false "${skip[@]}")"
expect "changes failed with outputs present" 1 "$root" "$(needs failure false false false "${skip[@]}")"
expect "changes output odd" 1 "$root" "$(needs success maybe true false "${ok[@]}")"
expect "a ci.yml job missing from needs" 1 "$root" "$(needs success true true false test=success lint=success sdk=success deny=success)"
expect "empty needs" 1 "$root" ""
expect "needs not an object" 1 "$root" "[]"

# A gated fuzz job (full && rust): the generic rule applies with no change to ci-ok.sh.
f="$work/fuzz"
mkdir -p "$f"
cp -R "$root/.github" "$f/"
printf '%s\n' '  fuzz:' '    needs: changes' \
  "    if: needs.changes.outputs.full == 'true' && needs.changes.outputs.rust == 'true'" \
  '    runs-on: ubuntu-latest' '    steps:' '      - run: "true"' >> "$f/.github/workflows/ci.yml"
expect "fuzz on main ran" 0 "$f" "$(needs success true true true "${ok[@]}" fuzz=success)"
expect "fuzz on a PR skipped" 0 "$f" "$(needs success true true false "${ok[@]}" fuzz=skipped)"
expect "fuzz skipped although full and rust" 1 "$f" "$(needs success true true true "${ok[@]}" fuzz=skipped)"
expect "fuzz ran on a docs-only main push" 1 "$f" "$(needs success false false true "${skip[@]}" fuzz=success)"
expect "fuzz failed" 1 "$f" "$(needs success true true true "${ok[@]}" fuzz=failure)"

if [ "$fail" -ne 0 ]; then
  echo "ci-ok tests failed"
  exit 1
fi
echo "ci-ok tests passed ($count cases)"
