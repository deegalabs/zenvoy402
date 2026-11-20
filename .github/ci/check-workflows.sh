#!/usr/bin/env bash
# Structural checks on the workflows (issue #42). Run from the repository root:
#   bash .github/ci/check-workflows.sh
# 1. Every `uses:` of a remote action is pinned by full commit SHA with a version comment.
# 2. In ci.yml, every job except `changes` and `ci-ok` has `needs: changes` and a job-level `if:`
#    on its outputs, and every job except `ci-ok` is listed in `ci-ok.needs` (one line, flow list).
# Parses the indentation ci.yml uses (2 spaces per level) instead of a YAML library, which the
# runner may lack; an unexpected layout fails the check rather than passing it.
set -euo pipefail
fail=0
wf=.github/workflows

unpinned=$(grep -nE '^[[:space:]-]*uses:' "$wf"/*.yml \
  | grep -vE 'uses:[[:space:]]+\./' \
  | grep -vE 'uses:[[:space:]]+[^@[:space:]]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]+v[0-9][0-9.]*[[:space:]]*$' || true)
if [ -n "$unpinned" ]; then
  echo "::error::actions not pinned by full commit SHA with a '# vX.Y.Z' comment:"
  printf '%s\n' "$unpinned"
  fail=1
fi

ci=$wf/ci.yml
jobs=$(awk '/^jobs:/{in_jobs=1; next} in_jobs && /^[^ #]/{in_jobs=0} in_jobs && /^  [A-Za-z0-9_-]+:[[:space:]]*$/{sub(/^  /,""); sub(/:.*/,""); print}' "$ci")
if [ -z "$jobs" ]; then
  echo "::error::no jobs found in $ci"
  exit 1
fi

# Prints the lines of one job block (indent 4 and deeper) of ci.yml.
job_block() {
  awk -v job="$1" '
    /^jobs:/ {in_jobs=1; next}
    in_jobs && /^[^ #]/ {in_jobs=0}
    in_jobs && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ {name=$0; sub(/^  /,"",name); sub(/:.*/,"",name); cur=(name==job); next}
    in_jobs && cur {print}
  ' "$ci"
}

needs_line=$(job_block ci-ok | grep -E '^    needs:[[:space:]]*\[' || true)
if [ -z "$needs_line" ]; then
  echo "::error::ci-ok must have a one-line 'needs: [ ... ]' list"
  exit 1
fi
okneeds=" $(printf '%s' "$needs_line" | sed -E 's/^ *needs:[[:space:]]*\[//; s/\].*$//; s/,/ /g') "

for j in $jobs; do
  [ "$j" = ci-ok ] && continue
  case "$okneeds" in
    *" $j "*) ;;
    *) echo "::error::job '$j' is missing from ci-ok.needs"; fail=1 ;;
  esac
  [ "$j" = changes ] && continue
  block=$(job_block "$j")
  if ! printf '%s\n' "$block" | grep -qE '^    needs:[[:space:]]*(changes|\[[^]]*\bchanges\b[^]]*\])[[:space:]]*$'; then
    echo "::error::job '$j' must have 'needs: changes'"
    fail=1
  fi
  if ! printf '%s\n' "$block" | grep -qE '^    if:.*needs\.changes\.outputs\.'; then
    echo "::error::job '$j' must have a job-level 'if:' on needs.changes.outputs"
    fail=1
  fi
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "workflow checks passed: $(printf '%s' "$jobs" | tr '\n' ' ')"
