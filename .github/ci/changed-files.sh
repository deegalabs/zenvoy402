#!/usr/bin/env bash
# Prints the paths changed between two commits, one per line (issue #42).
# --no-renames: a rename is listed under both its old and its new path. Without it git prints only
# the destination, so a file moved out of crates/ into docs/ would look like a docs-only change.
set -euo pipefail
if [ "$#" -ne 2 ]; then
  echo "usage: $0 <base> <head>" >&2
  exit 2
fi
git diff --name-only --no-renames "$1" "$2"
