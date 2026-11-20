#!/usr/bin/env bash
# Tests for classify.sh and changed-files.sh (issue #42). Run from the repository root:
#   bash .github/ci/test-classify.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0

expect() { # <name> <expected rust> <expected sdk> ; paths on stdin
  local name=$1 want="rust=$2 sdk=$3" got
  got=$(bash "$here/classify.sh" | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: want '$want', got '$got'"
    fail=1
  fi
}

printf 'README.md\ndocs/adr/0007-platform-strategy.md\nresults/x.json\nLICENSE-MIT\n' | expect "docs only" false false
printf 'spikes/ironwood-spend/src/main.rs\n.claude/settings.json\n' | expect "spikes and .claude only" false false
printf 'sdk/python/zenvoy402/client.py\nsdk/mcp/README.md\n' | expect "sdk only" false true
printf 'docs/API.md\nsdk/typescript/src/index.ts\n' | expect "docs and sdk" false true
printf 'crates/zenvoyd/src/main.rs\n' | expect "rust source" true true
printf 'Cargo.lock\n' | expect "lockfile" true true
printf 'rust-toolchain.toml\n' | expect "toolchain" true true
printf '.github/workflows/ci.yml\n' | expect "workflow" true true
printf '.github/pull_request_template.md\n' | expect "nested markdown outside docs/" true true
printf 'crates/zenvoy-x402/tests/fixtures/cipherpay/README.md\n' | expect "markdown inside crates/" true true
printf 'fuzz/seeds/parse/README.md\n' | expect "markdown inside fuzz/" true true
printf 'deploy/docker/Dockerfile\n' | expect "deploy" true true
printf 'bench/tor_latency.py\n' | expect "unclassified" true true
printf '(unknown)\n' | expect "unknown marker" true true
printf '' | expect "empty input" true true
printf '::set-output name=rust::false\n' | expect "workflow-command file name" true true
printf 'docs/a.md' | expect "last line without newline" false false
printf 'docs/a.md\ncrates/x/src/lib.rs' | expect "code on a last line without newline" true true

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
if printf '%s\n' "$files" | grep -qx 'crates/x/src/old.rs'; then
  echo "ok   rename lists the source path"
else
  echo "FAIL rename lists the source path: got: $(printf '%s' "$files" | tr '\n' ' ')"
  fail=1
fi
printf '%s\n' "$files" | expect "rename out of crates/ into docs-class paths" true true

if [ "$fail" -ne 0 ]; then
  echo "classifier tests failed"
  exit 1
fi
echo "classifier tests passed"
