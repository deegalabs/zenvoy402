#!/usr/bin/env bash
# Reads changed paths on stdin, one per line, and prints `rust=<bool>` and `sdk=<bool>` (issue #42).
# Anything not recognised as docs or SDK runs everything; no input at all also runs everything.
set -euo pipefail
rust=false
sdk=false
seen=false
while IFS= read -r f || [ -n "$f" ]; do
  seen=true
  case "$f" in
    # Docs-class directories. No test, build script or Dockerfile reads these (checked 2026-11-19).
    docs/*|results/*|.claude/*|spikes/*) ;;
    sdk/*) sdk=true ;;
    # Any other nested path, Markdown or not, can be read by a build or a test
    # (crates/**/fixtures, fuzz seeds, .github/): run everything.
    */*) rust=true; sdk=true ;;
    # Top-level docs only.
    *.md|LICENSE-*) ;;
    *) rust=true; sdk=true ;;
  esac
done
if [ "$seen" = false ]; then
  rust=true
  sdk=true
fi
echo "rust=$rust"
echo "sdk=$sdk"
