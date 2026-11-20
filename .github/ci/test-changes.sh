#!/usr/bin/env bash
# Tests for changes.sh (issue #42): event handling, diff bases, fallbacks. Run from anywhere.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0
count=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
g() { git -c user.name=ci -c user.email=ci@invalid -c init.defaultBranch=main "$@"; }

# <name> <want line: "full rust sdk test_os sdk_os"> <repo dir> <EVENT> <BEFORE> <REF>
expect() {
  local name=$1 want=$2 dir=$3 out got
  count=$((count + 1))
  out="$work/out.$count"
  : > "$out"
  if (cd "$dir" && EVENT=$4 BEFORE=$5 REF=$6 GITHUB_OUTPUT=$out bash "$here/changes.sh" > "$work/log.$count" 2>&1); then
    got="$(sed -n 's/^full=//p' "$out") $(sed -n 's/^rust=//p' "$out") $(sed -n 's/^sdk=//p' "$out") $(sed -n 's/^test_os=//p' "$out") $(sed -n 's/^sdk_os=//p' "$out")"
  else
    got="(changes.sh failed: $(tail -1 "$work/log.$count"))"
  fi
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: want '$want', got '$got'"
    fail=1
  fi
}
linux='["ubuntu-latest"] ["ubuntu-latest"]'
all='["ubuntu-latest","macos-latest","windows-latest"] ["ubuntu-latest","windows-latest"]'

r="$work/repo"
mkdir -p "$r" && cd "$r"
g init -q .
git remote add origin "$r"
mkdir -p crates/x docs sdk/python
echo a > crates/x/lib.rs
g add -A && g commit -qm base
base=$(git rev-parse HEAD)
echo b > docs/a.md && g add -A && g commit -qm docs

# A PR merge commit whose first parent is the base.
g checkout -qb pr "$base"
mkdir -p docs && echo c > docs/b.md && g add -A && g commit -qm pr-docs
g checkout -q main
g merge -q --no-ff pr -m "merge docs PR"
expect "PR, docs only" "false false false $linux" "$r" pull_request "" refs/pull/1/merge
g checkout -qb pr2 "$base"
mkdir -p sdk/python && echo s > sdk/python/c.py && g add -A && g commit -qm pr-sdk
g checkout -q main
g merge -q --no-ff pr2 -m "merge sdk PR"
expect "PR, sdk only" "false false true $linux" "$r" pull_request "" refs/pull/2/merge
g checkout -qb pr3 "$base"
echo d > crates/x/lib.rs && g add -A && g commit -qm pr-code
g checkout -q main
g merge -q --no-ff pr3 -m "merge code PR" -X theirs
expect "PR, code" "false true true $linux" "$r" pull_request "" refs/pull/3/merge

before=$(git rev-parse HEAD)
mkdir -p docs && echo e > docs/c.md && g add -A && g commit -qm "docs push"
expect "push to main, docs-only diff from before" "true false false $all" "$r" push "$before" refs/heads/main
expect "push to main, code in the diff from before" "true true true $all" "$r" push "$base" refs/heads/main
expect "push to main, before all zeros" "true true true $all" "$r" push 0000000000000000000000000000000000000000 refs/heads/main
expect "push to main, before not fetchable" "true true true $all" "$r" push 1111111111111111111111111111111111111111 refs/heads/main
expect "push to main, before empty" "true true true $all" "$r" push "" refs/heads/main
expect "push of a tag, docs-only diff from before" "true true true $all" "$r" push "$before" refs/tags/v0.1.0
expect "schedule" "true true true $all" "$r" schedule "" refs/heads/main
expect "workflow_dispatch" "true true true $all" "$r" workflow_dispatch "" refs/heads/zv/x

# A PR merge with an empty diff: run everything.
g checkout -qb pr4 HEAD
g commit -q --allow-empty -m empty
g checkout -q main
g merge -q --no-ff pr4 -m "merge empty PR"
expect "PR, empty diff" "false true true $linux" "$r" pull_request "" refs/pull/5/merge

# A PR checkout without a parent (HEAD^1 missing): run everything.
s="$work/single"
mkdir -p "$s" && cd "$s"
g init -q . && mkdir docs && echo a > docs/a.md && g add -A && g commit -qm only
expect "PR, no first parent" "false true true $linux" "$s" pull_request "" refs/pull/4/merge

if [ "$fail" -ne 0 ]; then
  echo "changes tests failed"
  exit 1
fi
echo "changes tests passed ($count cases)"
