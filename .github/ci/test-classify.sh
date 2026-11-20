#!/usr/bin/env bash
# Tests for classify.sh and changed-files.sh (issue #42). Run from anywhere:
#   bash .github/ci/test-classify.sh
# Every check runs in this shell (no `... | check` pipelines, whose last element would run in a
# subshell and lose `fail=1`), so any failing case makes the script exit 1.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0
count=0

expect() { # <name> <want rust> <want sdk> <input, given verbatim on stdin>
  local name=$1 want="rust=$2 sdk=$3" got
  count=$((count + 1))
  got=$(printf '%s' "$4" | bash "$here/classify.sh" | tr '\n' ' ' | sed 's/ $//') || got="(classify.sh failed)"
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: want '$want', got '$got'"
    fail=1
  fi
}

expect "docs only" false false $'README.md\ndocs/adr/0007-platform-strategy.md\nresults/x.json\nLICENSE-MIT\n'
expect "spikes and .claude only" false false $'spikes/ironwood-spend/src/main.rs\n.claude/settings.json\n'
expect "sdk only" false true $'sdk/python/zenvoy402/client.py\nsdk/mcp/README.md\n'
expect "docs and sdk" false true $'docs/API.md\nsdk/typescript/src/index.ts\n'
expect "rust source" true true $'crates/zenvoyd/src/main.rs\n'
expect "lockfile" true true $'Cargo.lock\n'
expect "toolchain" true true $'rust-toolchain.toml\n'
expect "workflow" true true $'.github/workflows/ci.yml\n'
expect "nested markdown outside docs/" true true $'.github/pull_request_template.md\n'
expect "markdown inside crates/" true true $'crates/zenvoy-x402/tests/fixtures/cipherpay/README.md\n'
expect "markdown inside fuzz/" true true $'fuzz/seeds/parse/README.md\n'
expect "deploy" true true $'deploy/docker/Dockerfile\n'
expect "unclassified" true true $'bench/tor_latency.py\n'
expect "unknown marker" true true $'(unknown)\n'
expect "empty input" true true ''
expect "workflow-command file name" true true $'::set-output name=rust::false\n'
expect "last line without newline" false false 'docs/a.md'
expect "code on a last line without newline" true true $'docs/a.md\ncrates/x/src/lib.rs'

# Renames: the source path must be listed (changed-files.sh uses --no-renames).
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
(
  cd "$repo"
  g() { git -c user.name=ci -c user.email=ci@invalid -c init.defaultBranch=main "$@"; }
  g init -q .
  mkdir -p crates/x/src crates/x/tests/fixtures
  echo 'pub fn f() {}' > crates/x/src/old.rs
  echo '[package]' > crates/x/Cargo.toml
  echo '{}' > crates/x/tests/fixtures/v.json
  g add -A && g commit -qm base
  g checkout -qb pr
  mkdir -p spikes docs
  g mv crates/x/src/old.rs spikes/old.rs
  g mv crates/x/tests/fixtures/v.json docs/v.json
  g mv crates/x/Cargo.toml crates/x/Cargo.md
  g commit -qm move
  g checkout -q main
  g merge -q --no-ff pr -m merge
)
files=$(cd "$repo" && bash "$here/changed-files.sh" HEAD^1 HEAD)
count=$((count + 1))
if printf '%s\n' "$files" | grep -qx 'crates/x/src/old.rs'; then
  echo "ok   rename lists the source path"
else
  echo "FAIL rename lists the source path: got: $(printf '%s' "$files" | tr '\n' ' ')"
  fail=1
fi
expect "rename out of crates/ into docs-class paths" true true "$files"

if [ "$fail" -ne 0 ]; then
  echo "classifier tests failed"
  exit 1
fi
echo "classifier tests passed ($count cases)"
